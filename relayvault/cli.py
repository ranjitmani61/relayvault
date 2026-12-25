import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

from pydantic import ValidationError

from relayvault import __version__
from relayvault.contracts import CommitCheckpointRequest
from relayvault.engine import RelayVaultEngine
from relayvault.files import publish_output, read_input

DISCLOSURE_GUIDANCE = (
    "Before sharing sensitive work, set RELAYVAULT_REDACTION_POLICY=review on every writer and server. "
    "The default block-uncertain policy can export unreviewed content. "
    "Omit confidential prose, fragmented values and unsupported formats before storage. "
    "Inspect the actual masked output locally before either assistant receives it."
)


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse embeds invalid values and unknown arguments in its normal error.
        super().error("Invalid command or arguments. Check --help for the required options.")


class Once(argparse.Action):
    """Reject ambiguous file choices and revision guards instead of using the last one."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("Option supplied more than once")
        setattr(namespace, self.dest, values)


def main() -> None:
    parser = SafeParser(
        prog="relayvault",
        description="Local pattern redaction and task handoffs",
        epilog=DISCLOSURE_GUIDANCE,
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    runtime = sub.add_parser("runtime-check", help="Report linked SQLite without opening a vault")
    runtime.add_argument(
        "--require-concurrent-wal",
        action="store_true",
        help="Fail unless the SQLite version includes the WAL-reset fix",
    )
    mcp = sub.add_parser("serve-mcp")
    mcp.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    mcp.add_argument("--port", type=int, default=8090)
    mcp.add_argument("--allow-agent-rehydrate", action="store_true")
    api = sub.add_parser("serve-api")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    for name in ("rehydrate-file", "dehydrate-file", "preview-file"):
        p = sub.add_parser(name, epilog=DISCLOSURE_GUIDANCE)
        p.add_argument("--workspace", required=True, action=Once)
        p.add_argument("--file", required=True, action=Once)
        if name != "preview-file":
            destination = p.add_mutually_exclusive_group()
            destination.add_argument(
                "--output",
                action=Once,
                type=Path,
                help="Create a new file in a private directory (default stdout)",
            )
            destination.add_argument(
                "--in-place", action="store_true", help="Retired. Use --output with a new filename"
            )
            p.add_argument(
                "--expect-sha256",
                action=Once,
                help="Require the exact SHA-256 of the approved input before converting any value",
            )
        if name == "rehydrate-file":
            p.add_argument(
                "--allow-partial", action="store_true", help="Explicitly allow unresolved placeholders"
            )
        if name == "dehydrate-file":
            p.add_argument(
                "--reviewed", action="store_true", help="Confirm local review when review policy is enabled"
            )
    commit = sub.add_parser(
        "commit", help="Save a UTF-8 checkpoint JSON file locally", epilog=DISCLOSURE_GUIDANCE
    )
    commit.add_argument("--file", required=True, action=Once)
    checkout = sub.add_parser("checkout", help="Export redacted state after review and integrity checks")
    checkout.add_argument("--workspace", required=True, action=Once)
    checkout.add_argument("--branch", action=Once)
    revision = checkout.add_mutually_exclusive_group()
    revision.add_argument("--commit", action=Once)
    revision.add_argument(
        "--expect-head", action=Once, help="Require this full checkpoint hash at the branch head"
    )
    checkout.add_argument(
        "--expect-repo",
        action=Once,
        help="Require exactly one git:REV evidence entry matching this full Git revision",
    )
    checkout.add_argument("--target-model")
    checkout.add_argument("--compact", action="store_true")
    log = sub.add_parser("log")
    log.add_argument("--workspace", required=True, action=Once)
    log.add_argument("--branch", action=Once)
    log.add_argument("--limit", type=int, default=20)
    for name in ("inspect-checkpoint", "approve-checkpoint"):
        p = sub.add_parser(name)
        p.add_argument("--workspace", required=True, action=Once)
        p.add_argument("--commit", required=True, action=Once)
        if name == "approve-checkpoint":
            p.add_argument(
                "--reviewed",
                action="store_true",
                required=True,
                help="Confirm that you inspected this exact checkpoint locally",
            )
    for name in ("backup", "restore", "rotate-key", "migrate-vault"):
        p = sub.add_parser(name)
        p.add_argument(
            "--destination", required=True, action=Once, help="New private vault directory; must not exist"
        )
        if name == "restore":
            p.add_argument("--source", required=True, action=Once)
    verify = sub.add_parser("verify-vault")
    verify.add_argument(
        "--contains",
        action=Once,
        help="Trusted externally retained checkpoint hash required in branch ancestry",
    )
    verify.add_argument("--workspace", action=Once)
    verify.add_argument("--branch", action=Once)
    args = parser.parse_args()
    try:
        execute(args)
    except sqlite3.Error:
        print("Error: Local database unavailable or corrupted. Check locks and backup.", file=sys.stderr)
        raise SystemExit(1) from None
    except (ValidationError, UnicodeError, json.JSONDecodeError, RecursionError):
        print(
            "Error: Invalid UTF-8 input or JSON schema. Check the request and configuration.", file=sys.stderr
        )
        raise SystemExit(1) from None
    except OSError:
        print(
            "Error: Local I/O failed. Check private paths, permissions and space. Inspect any output before retrying.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


def execute(args):
    if args.command == "runtime-check":
        version = sqlite3.sqlite_version_info
        # Upstream fixes documented at https://sqlite.org/wal.html#the_wal_reset_bug
        fixed = version >= (3, 51, 3) or version in {(3, 44, 6), (3, 50, 7)}
        print(json.dumps({"sqlite_version": sqlite3.sqlite_version, "wal_reset_fix_by_version": fixed}))
        if args.require_concurrent_wal and not fixed:
            raise RuntimeError("SQLite WAL-reset fix unconfirmed. Upgrade SQLite before concurrent use")
        return
    if args.command in ("dehydrate-file", "rehydrate-file") and args.in_place:
        raise ValueError("--in-place cannot protect concurrent edits. Use --output with a new filename")
    if args.command == "commit":
        from .strict_json import loads

        payload = read_input(Path(args.file))
        try:
            request = loads(payload)
        except ValueError:
            raise ValueError("Invalid checkpoint JSON. Use UTF-8 and unique field names") from None
        req = CommitCheckpointRequest.model_validate(request)
        print(json.dumps(RelayVaultEngine().commit_checkpoint(**req.model_dump()), indent=2))
        return
    if args.command == "serve-mcp":
        from relayvault.mcp_server import run_server

        run_server(args.transport, args.port, args.allow_agent_rehydrate)
        return
    if args.command == "serve-api":
        import uvicorn

        from relayvault.access import configured_clients

        configured_clients()
        uvicorn.run(
            "relayvault.rest_api:app", host=args.host, port=args.port, proxy_headers=False, access_log=False
        )
        return
    if args.command in ("migrate-vault", "restore"):
        from relayvault.maintenance import migrate_vault, restore_vault

        destination = Path(args.destination).absolute()
        if args.command == "restore":
            restore_vault(Path(args.source).absolute(), destination)
        else:
            migrate_vault(
                Path(os.environ.get("RELAYVAULT_HOME", Path.home() / ".relayvault")).absolute(), destination
            )
        print(f"Verified {args.command} at {destination}; source data preserved")
        return
    if args.command in (
        "verify-vault",
        "backup",
        "rotate-key",
        "checkout",
        "log",
        "inspect-checkpoint",
        "approve-checkpoint",
        "rehydrate-file",
    ):
        from relayvault.maintenance import require_vault

        require_vault(Path(os.environ.get("RELAYVAULT_HOME", Path.home() / ".relayvault")))
    engine = RelayVaultEngine()
    if args.command == "checkout":
        result = engine.checkout_handoff(
            args.workspace,
            args.branch if args.branch is not None else "main",
            args.commit,
            args.target_model,
            compact=args.compact,
        )
        if result is None:
            raise ValueError("Checkpoint not found")
        if args.expect_head is not None and args.expect_head != result["commit_hash"]:
            raise ValueError(
                "Branch head differs from the expected revision. Reconcile history before resuming"
            )
        if args.expect_repo is not None:
            if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", args.expect_repo):
                raise ValueError("Supply the full lowercase Git revision for --expect-repo")
            evidence = result.get("context", {}).get("evidence", [])
            revisions = [item for item in evidence if item.lstrip().lower().startswith("git:")]
            if revisions != ["git:" + args.expect_repo]:
                raise ValueError(
                    "Repository evidence missing, ambiguous or stale. Verify the Git revision before resuming"
                )
        print(json.dumps(result, indent=2))
        return
    if args.command in ("rehydrate-file", "dehydrate-file", "preview-file"):
        target = Path(args.file)
        content = read_input(target)
        if args.command == "preview-file":
            print(json.dumps(engine.preview_text(content), indent=2))
            return
        if (
            args.expect_sha256 is not None
            and hashlib.sha256(content.encode()).hexdigest() != args.expect_sha256
        ):
            raise ValueError("File differs from the trusted input. Review before converting")
        if args.command == "rehydrate-file":
            transformed, _ = engine.rehydrate_text(args.workspace, content, allow_partial=args.allow_partial)
        else:
            if engine.policy == "review" and not args.reviewed:
                raise ValueError("Local review required; inspect preview-file then pass --reviewed")
            transformed, _ = engine.redact_text(args.workspace, content)
        if args.output is not None:
            publish_output(args.output, transformed.encode("utf-8"))
        else:
            sys.stdout.buffer.write(transformed.encode("utf-8"))
    elif args.command == "log":
        print(json.dumps(engine.list_checkpoints(args.workspace, args.branch, args.limit), indent=2))
    elif args.command == "inspect-checkpoint":
        state = engine.checkout_handoff(args.workspace, commit_hash=args.commit, _local_review=True)
        if state is None:
            raise ValueError("Checkpoint not found")
        print(json.dumps(state, indent=2))
    elif args.command == "approve-checkpoint":
        engine.approve_checkpoint(args.workspace, args.commit)
        print("Checkpoint approved for export")
    elif args.command == "verify-vault":
        engine.verify_all(workspace_id=args.workspace, branch=args.branch, contains=args.contains)
        print("Vault integrity verified")
    elif args.command in ("backup", "rotate-key"):
        from relayvault.maintenance import backup_vault, rotate_key

        operation = backup_vault if args.command == "backup" else rotate_key
        operation(engine, Path(args.destination))
        print(f"Verified {args.command} at {args.destination}; source data preserved")


if __name__ == "__main__":
    main()
