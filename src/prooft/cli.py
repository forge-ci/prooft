"""``prooft`` command line.

    prooft [--test] [--push] [--no-pr] [--no-lint]
                                     the runner: lint (assumed), then tests, then push and PR
    prooft check-build               exit 0 only when lint passed on the working tree, else 3
    prooft run LANE -- CMD...        run CMD; on success stamp HEAD for LANE's gates
           [--format legacy|v3] [--emit-compat] [--scope S --sign --ledger DIR]
    prooft remote --base REV         run soldr's remote-only lint; stamp what the signed result proves
    prooft verify [REV]              show every gate's state on REV (default HEAD; dual v1/v2 + v3)
           [--require GATE ...]      fail unless each named gate is valid
           [--scope S --require-signed --scope-policy FILE --ledger DIR [--trust-root sigstore|CA.pem]]
    prooft verify-dag --base REV     walk Git-DAG from HEAD to merge-base and compose domain proofs
           [--head REV] [--mode local-writer|hosted-writer|external-fork|release] [--require-domain D ...]
           (alias: `prooft dag-verify`)
    prooft sign-ci LANE OUT          sign an already passed CI lane/surface (--format legacy|v3 [--emit-compat])
    prooft plan --base REV [--head REV] [--title T] [--fork] [--github-output]
    prooft queue --pr-head REV --queue-head REV --base REV [--ledger DIR|github]
    prooft lanes                     list lanes and the gates each proves
    prooft soldr [--host T] [-- CMD]  run soldr lint (porcelain); stamp the Rust and Python gates whose steps passed
    prooft emit [REV] [-o FILE]      REV's valid attestations as a JSON bundle
    prooft apply FILE|-              stamp HEAD with the bundle entries valid for HEAD
    prooft hook install [--force]    install the pre-push hook
    prooft check-push                what the hook runs (git pre-push stdin)

Exit codes: 0 ok, 1 a check failed / something must run, 2 usage or policy error,
3 refused (the runner, check-build).
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from enum import Enum
import json
from pathlib import Path
import sys
import time

import prooft
from prooft import hook, remote, runner
from prooft._env import EnvKey, flag, get_str, get_str_or
from prooft.attestation import JsonValue, check_scope
from prooft.dag import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_NODES,
    BaseAnchorVerifier,
    HostedOidcProofProvider,
    OidcBaseAnchorVerifier,
    OptimisticLocalBaseAnchor,
    TrustContext,
    TrustMode,
    parse_trust_mode,
)
from prooft.git import Commit
from prooft.ledger import DEFAULT_NAME, DirLedger, GitHubArtifacts, Ledger
from prooft.policy import PolicyError
from prooft.proof_v3 import CiProof
from prooft.signing import (
    BadSignature,
    ScopeOwners,
    SignedCheck,
    SigstoreSigner,
    bundle_digest,
    proof_statement,
    statement,
    trust_root,
    verify_ci,
)
from prooft.verify import Plan


class OutputFormat(Enum):
    """Trailer / attestation emission format."""

    LEGACY = "legacy"
    V3 = "v3"


_FORMAT_BY_WIRE: dict[str, OutputFormat] = {"legacy": OutputFormat.LEGACY, "v3": OutputFormat.V3}


def _parse_output_format(raw: str) -> OutputFormat:  # stringly: edge
    fmt = _FORMAT_BY_WIRE.get(raw)
    if fmt is None:
        raise ValueError(f"unsupported --format {raw!r}: expected legacy or v3")
    return fmt


def _plan_report(plan: Plan, as_json: bool) -> str:
    if as_json:
        return json.dumps(
            {
                "sha": plan.verdict.sha,
                "skipped": list(plan.skipped),
                "run": list(plan.run),
                "jobs": [{"job": j.job, "skip": j.skip, "reason": j.reason} for j in plan.jobs],
            },
            indent=2,
        )
    return "\n".join(f"{'skip' if j.skip else 'run '} {j.job}  ({j.reason})" for j in plan.jobs)


def _write_outputs(plan: Plan) -> None:
    path = get_str(EnvKey.GITHUB_OUTPUT)
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in plan.outputs().items():
            handle.write(f"{key}={value}\n")


def _run_flag_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    _add_scope(p, "stamp the attestation with this scope (version 2/3 record)")
    p.add_argument("--format", choices=["legacy", "v3"], default="legacy")
    p.add_argument("--emit-compat", action="store_true")
    p.add_argument("--sign", action="store_true")
    p.add_argument("--ledger", default="")
    return p


def _extract_run_cmd(args: argparse.Namespace) -> list[str]:
    raw_cmd = [str(c) for c in args.cmd]
    if "--" not in raw_cmd:
        return raw_cmd
    sep = raw_cmd.index("--")
    pre_flags, cmd = raw_cmd[:sep], raw_cmd[sep + 1 :]
    if pre_flags:
        extra = _run_flag_parser().parse_args(pre_flags)
        for attr in ("scope", "emit_compat", "sign", "ledger"):
            val = getattr(extra, attr)
            if val:
                setattr(args, attr, val)
        if extra.format != "legacy":
            args.format = extra.format
    return cmd


def _cmd_run(repo: prooft.Repo, args: argparse.Namespace) -> int:
    cmd = _extract_run_cmd(args)
    if not cmd:
        raise ValueError("run needs a command after --")
    if args.sign and (not args.scope or not args.ledger):
        raise ValueError("--sign needs --scope and --ledger DIR (where the bundle is stored)")
    bundles = DirLedger(Path(args.ledger)) if args.sign else None
    signer = SigstoreSigner() if args.sign else None
    fmt = _parse_output_format(args.format)
    if fmt is OutputFormat.V3:
        sha = repo.run_surface(
            args.lane,
            cmd,
            scope=args.scope,
            emit_compat=args.emit_compat,
            signer=signer,
            bundles=bundles,
        )
    else:
        sha = repo.lane(args.lane).run(cmd, scope=args.scope, signer=signer, bundles=bundles)
    print(f"attested {args.lane} on {sha[:12]}")
    return 0


def _cmd_verify(repo: prooft.Repo, args: argparse.Namespace) -> int:
    signed: SignedCheck | None = None
    if args.require_signed:
        if not args.scope or not args.scope_policy or not args.ledger:
            raise ValueError("--require-signed needs --scope, --scope-policy FILE and --ledger DIR")
        signed = SignedCheck(
            trust_root(args.trust_root), ScopeOwners.load(args.scope_policy), DirLedger(Path(args.ledger))
        )
    evidence = DirLedger(Path(args.ledger)) if args.ledger else None
    policy = repo.policy()
    required: list[str] = list(dict.fromkeys(args.require))
    unknown = [gate for gate in required if gate not in policy.gates]
    if unknown:
        raise ValueError(f"--require: not a gate in {policy.source}: {', '.join(map(repr, unknown))}")
    verdict = repo.verify(args.rev, policy=policy, scope=args.scope, signed=signed, evidence=evidence)
    if args.json:
        rows = [{"gate": s.gate, "state": str(s.state), "detail": s.detail} for s in verdict.statuses]
        print(json.dumps(rows, indent=2))
    else:
        for status in verdict.statuses:
            print(f"{status.state!s:13} {status.gate}  ({status.detail})")
        for problem in verdict.malformed:
            print(f"malformed     {problem}")
    lacking = 0
    for gate in required:
        # every record of the gate counts: a duplicate after a valid one still fails it
        bad = [s.state for s in verdict.statuses if s.gate == gate and not s.ok]
        if bad:
            lacking += 1
            print(f"prooft: required gate {gate} is {bad[0]}", file=sys.stderr)
    return 1 if lacking or verdict.errors or verdict.malformed else 0


def _cmd_remote(repo: prooft.Repo, args: argparse.Namespace) -> int:
    ledger = Path(args.ledger) if args.ledger else None
    try:
        gates = remote.attest(repo, args.base, ledger=ledger, timeout=args.timeout)
    except remote.RemoteRefused as exc:
        print(f"prooft: remote: {exc}; nothing was stamped", file=sys.stderr)
        return 1
    for gate in gates:
        print(f"attested {gate}")
    return 0


def _cmd_sign_ci(repo: prooft.Repo, args: argparse.Namespace) -> int:
    head = repo.commit()
    if not flag(EnvKey.GITHUB_ACTIONS) or get_str(EnvKey.GITHUB_SHA) != head.sha:
        raise ValueError("sign-ci requires GitHub Actions with the exact GITHUB_SHA checked out")
    scope = check_scope(get_str_or(EnvKey.GITHUB_REPOSITORY_ID))
    if not scope.isascii() or not scope.isdecimal():
        raise ValueError("sign-ci requires GITHUB_REPOSITORY_ID")
    policy = repo.policy(head.sha)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    fmt = _parse_output_format(args.format)
    signer = SigstoreSigner()
    if fmt is OutputFormat.V3:
        _sign_ci_v3(repo, head=head, policy=policy, surface_name=args.lane, scope=scope, output=output, signer=signer)
        if args.emit_compat and repo.lane(args.lane, policy=policy).gates:
            _sign_ci_legacy(
                repo, head=head, policy=policy, lane_name=args.lane, scope=scope, output=output, signer=signer
            )
        return 0
    _sign_ci_legacy(repo, head=head, policy=policy, lane_name=args.lane, scope=scope, output=output, signer=signer)
    return 0


def _sign_ci_legacy(
    repo: prooft.Repo,
    *,
    head: Commit,
    policy: prooft.Policy,
    lane_name: str,
    scope: str,
    output: Path,
    signer: SigstoreSigner,
) -> None:
    lane = repo.lane(lane_name, policy=policy)
    if not lane.gates:
        raise ValueError(f"lane {lane.name!r} proves no checks")
    gates: list[JsonValue] = [*sorted(lane.gates)]
    payload = statement(
        tree=head.tree,
        parents=head.parents,
        predicate={
            "scope": scope,
            "head": head.sha,
            "lane": lane.name,
            "gates": gates,
            "key": repo.keys(lane.policy, head.sha).get(lane.name, ""),
            "at": int(time.time()),
        },
    )
    bundle = signer.sign(payload)
    (output / "attestation.json").write_bytes(payload)
    (output / "attestation.sigstore.json").write_bytes(bundle)


def _sign_ci_v3(
    repo: prooft.Repo,
    *,
    head: Commit,
    policy: prooft.Policy,
    surface_name: str,
    scope: str,
    output: Path,
    signer: SigstoreSigner,
) -> None:
    spec = policy.surfaces.get(surface_name)
    if spec is None:
        raise ValueError(f"surface {surface_name!r} is not declared in {policy.source}")
    all_digests = repo.domain_digests(policy, head.sha)
    domains = {dom: all_digests[dom] for dom in spec.proves_domains if dom in all_digests}
    if len(domains) != len(spec.proves_domains):
        raise ValueError(f"surface {surface_name!r} references undeclared domain(s)")
    now_ts = int(time.time())
    payload = proof_statement(
        tree=head.tree,
        parents=head.parents,
        predicate={
            "v": 3,
            "scope": scope,
            "head": head.sha,
            "surface": spec.name,
            "cmd": spec.canonical_cmd,
            "domains": {k: domains[k] for k in sorted(domains)},
            "at": now_ts,
        },
    )
    bundle = signer.sign(payload)
    trailer = CiProof.new_oidc(
        surface=spec.name,
        cmd=spec.canonical_cmd,
        domains=domains,
        tree=head.tree,
        parents=head.parents,
        bundle_sha256=bundle_digest(bundle),
        scope=scope,
        at=now_ts,
    ).to_trailer()
    (output / "proof-v3.json").write_bytes(payload)
    (output / "proof-v3.sigstore.json").write_bytes(bundle)
    (output / "proof-v3.trailer.txt").write_text(trailer + "\n", encoding="utf-8")


def _cmd_verify_dag(repo: prooft.Repo, args: argparse.Namespace) -> int:
    policy = repo.policy(args.base)
    required: list[str] = list(dict.fromkeys(args.require_domain)) or sorted(policy.domains)
    unknown = [dom for dom in required if dom not in policy.domains]
    if unknown:
        raise ValueError(f"--require-domain: not a domain in {policy.source}: {', '.join(map(repr, unknown))}")
    mode = parse_trust_mode(args.mode)
    signed_check: SignedCheck | None = None
    hosted_proofs: HostedOidcProofProvider | None = None
    base_verifier: BaseAnchorVerifier | None = None
    if args.scope_policy and args.ledger:
        ledger_dir = Path(args.ledger)
        signed_check = SignedCheck(
            trust_root(args.trust_root), ScopeOwners.load(args.scope_policy), DirLedger(ledger_dir)
        )
        if args.scope:
            hosted_proofs = HostedOidcProofProvider(signed_check, args.scope, bundle_dir=ledger_dir)
            base_verifier = OidcBaseAnchorVerifier(signed_check, args.scope, bundle_dir=ledger_dir)
    if args.optimistic_base and mode is TrustMode.LOCAL_WRITER and base_verifier is None:
        base_verifier = OptimisticLocalBaseAnchor(remote_ref=args.base)
    ctx = TrustContext(
        mode=mode,
        scope=args.scope,
        signed_check=signed_check,
        hosted_proofs=hosted_proofs,
        base_verifier=base_verifier,
        max_depth=args.max_depth,
        max_nodes=args.max_nodes,
    )
    resolution = repo.resolve_dag(args.base, args.head, policy=policy, trust=ctx)
    if args.json:
        print(json.dumps(resolution.to_dict(), indent=2))
    else:
        for name in sorted(resolution.domains):
            dom = resolution.domains[name]
            print(f"{dom.status.value:13} {name}  ({dom.detail})")
        if resolution.failed_closed:
            print(f"failed-closed {resolution.failure.value}: {resolution.failure_detail}", file=sys.stderr)
    missing = [dom for dom in required if not resolution.is_domain_proven(dom)]
    return 1 if resolution.failed_closed or missing else 0


def _cmd_verify_signed(_repo: prooft.Repo, args: argparse.Namespace) -> int:
    try:
        proof = trust_root(args.trust_root).open(Path(args.bundle).read_bytes())
        verify_ci(
            proof,
            Path(args.payload).read_bytes(),
            repository=args.repository,
            workflow=args.workflow,
            ref=args.ref,
            head=args.head,
            checks=args.check,
        )
    except BadSignature as exc:
        print(f"prooft: {exc}", file=sys.stderr)
        return 1
    print(f"verified signed checks on {args.head}")
    return 0


def _cmd_lanes(repo: prooft.Repo, _: argparse.Namespace) -> int:
    policy = repo.policy()
    for lane in policy.lanes:
        print(f"{lane}: {', '.join(g.path for g in policy.lane_gates(lane))}")
    return 0


def _add_scope(p: argparse.ArgumentParser, help_text: str = "") -> None:
    p.add_argument(
        "--scope",
        default="",
        help=help_text or "require proofs from this scope (a correctness guard, not a security boundary)",
    )


def _ledger(args: argparse.Namespace) -> Ledger | None:
    spec: str = args.ledger
    if not spec:
        return None
    if spec == "github":
        repository = get_str_or(EnvKey.GITHUB_REPOSITORY)
        return GitHubArtifacts(repository, get_str_or(EnvKey.GITHUB_TOKEN), name=args.ledger_name)
    return DirLedger(Path(spec), name=args.ledger_name)


def _lane_keys(args: argparse.Namespace) -> dict[str, str]:
    pairs: list[str] = args.lane_key
    out: dict[str, str] = {}
    for pair in pairs:
        lane, sep, key = pair.partition("=")
        if not sep or not lane or not key:
            raise SystemExit(f"prooft: --lane-key wants LANE=KEY, got {pair!r}")
        out[lane] = key
    return out


def _cmd_plan(repo: prooft.Repo, args: argparse.Namespace) -> int:
    if args.command == "plan":
        plan = repo.plan(
            args.base,
            args.head,
            title=args.title,
            fork=args.fork,
            ledger=_ledger(args),
            keys=_lane_keys(args),
            scope=args.scope,
        )
    else:
        plan = repo.queue(
            pr_head=args.pr_head,
            queue_head=args.queue_head,
            base=args.base,
            ledger=_ledger(args),
            keys=_lane_keys(args),
            scope=args.scope,
        )
    print(_plan_report(plan, args.json))
    if args.github_output:
        _write_outputs(plan)
    return 0


def _cmd_soldr(repo: prooft.Repo, args: argparse.Namespace) -> int:
    cmd = [str(c) for c in args.cmd]
    if cmd[:1] == ["--"]:
        cmd = cmd[1:]
    result = repo.soldr(cmd or ("soldr", "lint", "rust", "--check"), host=args.host)
    for gate in result.gates:
        print(f"attested {gate}")
    if not result.gates:
        print("no declared gate passed; nothing attested")
    return 0 if result.ok else 1


def _cmd_emit(repo: prooft.Repo, args: argparse.Namespace) -> int:
    text = json.dumps(repo.emit(args.rev), indent=2) + "\n"
    if args.output in (None, "-"):
        sys.stdout.write(text)
    else:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    return 0


def _cmd_apply(repo: prooft.Repo, args: argparse.Namespace) -> int:
    if args.bundle == "-":
        bundle = json.load(sys.stdin)
    else:
        with open(args.bundle, encoding="utf-8") as handle:
            bundle = json.load(handle)
    gates = repo.apply(bundle)
    for gate in gates:
        print(f"applied {gate}")
    if not gates:
        print("nothing in the bundle is valid for HEAD")
    return 0 if gates else 1


def _cmd_hook(repo: prooft.Repo, args: argparse.Namespace) -> int:
    print(f"installed {hook.install(repo, force=args.force)}")
    return 0


def _cmd_check_push(repo: prooft.Repo, _: argparse.Namespace) -> int:
    result = hook.check_push(repo, sys.stdin)
    for line in result.lines:
        print(line, file=sys.stderr)
    return 0 if result.ok else 1


def _cmd_check_build(repo: prooft.Repo, _: argparse.Namespace) -> int:
    ok, message = runner.check_build(repo)
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 3


COMMANDS = {
    "check-build": _cmd_check_build,
    "run": _cmd_run,
    "verify": _cmd_verify,
    "verify-dag": _cmd_verify_dag,
    "dag-verify": _cmd_verify_dag,
    "remote": _cmd_remote,
    "sign-ci": _cmd_sign_ci,
    "verify-signed": _cmd_verify_signed,
    "lanes": _cmd_lanes,
    "plan": _cmd_plan,
    "queue": _cmd_plan,
    "hook": _cmd_hook,
    "check-push": _cmd_check_push,
    "soldr": _cmd_soldr,
    "emit": _cmd_emit,
    "apply": _cmd_apply,
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prooft", description="Proof marks for client builds.")
    parser.add_argument("-C", dest="path", default=".", help="repository path (default: .)")
    parser.add_argument("--version", action="version", version=f"prooft {prooft.__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="run a lane or v3 surface and stamp HEAD on success")
    p_run.add_argument("lane")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER)
    _add_scope(p_run, "stamp the attestation with this scope (version 2/3 record)")
    p_run.add_argument("--format", choices=["legacy", "v3"], default="legacy", help="trailer format (default: legacy)")
    p_run.add_argument(
        "--emit-compat",
        action="store_true",
        help="with --format v3, also emit legacy Ci-Attestation trailers during migration",
    )
    p_run.add_argument(
        "--sign", action="store_true", help="sign with Sigstore + the job's OIDC identity (v3; prooft[sign])"
    )
    p_run.add_argument("--ledger", default="", help="directory that stores the signed bundle (with --sign)")

    p_remote = sub.add_parser("remote", help="stamp from a signed remote-only soldr lint result")
    p_remote.add_argument("--base", required=True, help="trusted rev whose policy pins the worker keys and gates")
    p_remote.add_argument("--ledger", default="", help="also copy the signed result here, for `plan --ledger`")
    p_remote.add_argument("--timeout", type=float, default=remote.DEFAULT_TIMEOUT, help="seconds (default: 3600)")

    p_verify = sub.add_parser(
        "verify",
        help="show every gate's state",
        description="Show every gate's state on REV.",
        epilog="Exit status: 1 if any record is invalid or malformed, or a --require gate is not valid; 2 for an "
        "unknown --require name or a usage or policy error; otherwise 0. So a gate with no attestation does not "
        "fail unless --require names it: do not use a plain verify as a gate.",
    )
    p_verify.add_argument("rev", nargs="?", default="HEAD")
    p_verify.add_argument(
        "--require", action="append", default=[], metavar="GATE", help="fail unless GATE is valid (repeatable)"
    )
    p_verify.add_argument("--json", action="store_true")
    _add_scope(p_verify)
    p_verify.add_argument("--require-signed", action="store_true", help="accept only verified signed v3 proofs")
    p_verify.add_argument("--scope-policy", default="", help="scope-owner policy JSON (with --require-signed)")
    p_verify.add_argument("--ledger", default="", help="directory holding Sigstore bundles or remote results")
    p_verify.add_argument("--trust-root", default="sigstore", help="`sigstore` (public good) or a CA certificate PEM")

    p_sign_ci = sub.add_parser("sign-ci", help="sign an already passed CI lane or v3 surface using public Sigstore")
    p_sign_ci.add_argument("lane")
    p_sign_ci.add_argument("output", help="directory for the attestation and its Sigstore bundle")
    p_sign_ci.add_argument(
        "--format", choices=["legacy", "v3"], default="legacy", help="output format (default: legacy)"
    )
    p_sign_ci.add_argument(
        "--emit-compat",
        action="store_true",
        help="with --format v3, also write legacy attestation.json + attestation.sigstore.json",
    )

    p_dag = sub.add_parser(
        "verify-dag",
        aliases=["dag-verify"],
        help="walk Git-DAG from HEAD to merge-base and compose domain proofs (v1/v2 + v3)",
    )
    p_dag.add_argument("--base", required=True, help="trusted base rev (policy source and merge-base anchor)")
    p_dag.add_argument("--head", default="HEAD", help="commit rev to verify (default: HEAD)")
    _add_scope(p_dag, "require proofs from this scope")
    p_dag.add_argument(
        "--mode",
        choices=["local-writer", "hosted-writer", "external-fork", "release"],
        default="hosted-writer",
        help="trust boundary mode (default: hosted-writer)",
    )
    p_dag.add_argument(
        "--require-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="fail unless DOMAIN is proven (repeatable; default: all policy domains)",
    )
    p_dag.add_argument("--ledger", default="", help="directory holding OIDC Sigstore bundles")
    p_dag.add_argument("--scope-policy", default="", help="scope-owner policy JSON for OIDC verification")
    p_dag.add_argument("--trust-root", default="sigstore", help="`sigstore` (public good) or a CA certificate PEM")
    p_dag.add_argument(
        "--optimistic-base",
        action="store_true",
        help="in local-writer mode only, treat merge-base as an optimistic base anchor",
    )
    p_dag.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help="max BFS depth (default: 32)")
    p_dag.add_argument("--max-nodes", type=int, default=DEFAULT_MAX_NODES, help="max BFS visited nodes (default: 64)")
    p_dag.add_argument("--json", action="store_true", help="output JSON resolution report")

    p_signed = sub.add_parser("verify-signed", help="verify a detached CI attestation")
    p_signed.add_argument("payload")
    p_signed.add_argument("bundle")
    p_signed.add_argument("--repository", required=True, help="expected owner/repo")
    p_signed.add_argument("--workflow", required=True, help="expected owner/repo/.github/workflows/file.yml@ref")
    p_signed.add_argument("--ref", required=True, help="expected source ref")
    p_signed.add_argument("--head", required=True, help="expected full commit SHA")
    p_signed.add_argument("--check", required=True, action="append", help="expected check (repeatable)")
    p_signed.add_argument("--trust-root", default="sigstore", help="sigstore (public good) or a test CA PEM")

    for name in ("plan", "queue"):
        p = sub.add_parser(name, help=f"decide which jobs a {name} run may skip")
        p.add_argument("--base", required=True)
        p.add_argument("--json", action="store_true")
        p.add_argument("--github-output", action="store_true", help="append skip_<job>=true|false to $GITHUB_OUTPUT")
        p.add_argument(
            "--ledger",
            default="",
            help="hosted proofs: a directory, or `github` (artifacts in $GITHUB_REPOSITORY, token $GITHUB_TOKEN)",
        )
        p.add_argument("--ledger-name", default=DEFAULT_NAME, help="entry name format with {lane} and {key}")
        _add_scope(p)
        p.add_argument(
            "--lane-key",
            action="append",
            default=[],
            metavar="LANE=KEY",
            help="use KEY as LANE's input key (repeatable; overrides prooft's own key)",
        )
        if name == "plan":
            p.add_argument("--head", default="HEAD")
            p.add_argument("--title", default="")
            p.add_argument("--fork", action="store_true")
        else:
            p.add_argument("--pr-head", required=True)
            p.add_argument("--queue-head", default="HEAD")

    sub.add_parser("lanes", help="list lanes and their gates")

    p_soldr = sub.add_parser("soldr", help="run soldr lint (porcelain) and stamp the Rust and Python gates it proved")
    p_soldr.add_argument("--host", help="host triple for host-only steps (default: detected)")
    p_soldr.add_argument("cmd", nargs=argparse.REMAINDER, help="default: soldr lint rust --check")

    p_emit = sub.add_parser("emit", help="print REV's valid attestations as a JSON bundle")
    p_emit.add_argument("rev", nargs="?", default="HEAD")
    p_emit.add_argument("-o", "--output", help="write to a file instead of stdout")

    p_apply = sub.add_parser("apply", help="stamp HEAD with a bundle's attestations that are valid for HEAD")
    p_apply.add_argument("bundle", help="bundle file, or - for stdin")

    p_hook = sub.add_parser("hook", help="install the pre-push hook")
    p_hook.add_argument("action", choices=["install"])
    p_hook.add_argument("--force", action="store_true", help="replace a custom hook (saved as pre-push.pre-prooft)")

    sub.add_parser("check-build", help="exit 0 only when lint passed on the working tree (else 3)")

    p_check = sub.add_parser("check-push", help="pre-push check (reads git pre-push lines on stdin)")
    p_check.add_argument("remote", nargs="?")
    p_check.add_argument("url", nargs="?")
    return parser


def _is_runner(argv: Sequence[str]) -> bool:
    """No subcommand: ``prooft``, ``prooft --test``, ``prooft -C DIR --push``."""
    rest = list(argv)
    if rest[:1] == ["-C"]:
        rest = rest[2:]
    elif rest[:1] and rest[0].startswith("-C"):
        rest = rest[1:]
    if not rest:
        return True
    return rest[0].startswith("-") and rest[0] not in ("-h", "--help", "--version")


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if _is_runner(argv):
        try:
            return runner.main(argv, prooft.open)
        except prooft.LaneFailed as exc:
            print(f"prooft: {exc}", file=sys.stderr)
            return 1
        except (PolicyError, RuntimeError, ValueError, FileNotFoundError) as exc:
            print(f"prooft: {exc}", file=sys.stderr)
            return 2
    args = _parser().parse_args(argv)
    try:
        return COMMANDS[args.command](prooft.open(args.path), args)
    except prooft.LaneFailed as exc:
        print(f"prooft: {exc}", file=sys.stderr)
        return 1
    except (PolicyError, RuntimeError, ValueError, FileNotFoundError) as exc:
        print(f"prooft: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
