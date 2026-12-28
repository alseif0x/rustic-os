# SPDX-License-Identifier: Apache-2.0
"""Build and test the RusticOS UEFI image from the repository root."""
import argparse
import json
from boot_support import agent_demo, gui_launcher, iso_builder, vm_installer
from boot_support.image import DEFAULT_MEMORY_MIB, MAX_MEMORY_MIB, build, memory_supported
from boot_support.runner import run, suite
from boot_support.scenarios import MODES
import image_profiles


def build_parser():
    """Construct the CLI parser for `tools/boot.py`."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=[
            "image",
            "run",
            "test",
            "gui",
            "demo",
            "iso",
            "release",
            "vm-install",
            "vm-boot",
            "vm-live",
            "profile",
        ],
    )
    parser.add_argument(
        "target",
        nargs="?",
        choices=["agents", "list", "verify", "compare"],
        default=None,
        help="optional subcommand for `demo` (`agents`) or `profile` (`list`, `verify`, `compare`)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="declarative image profile name or `.toml` path (e.g. `core`, `desktop`, `intelligence`, `developer`)",
    )
    parser.add_argument(
        "--profile-file",
        default=None,
        help="explicit path to a custom declarative image profile `.toml` file",
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=None,
        help="two or more image profile names/paths for `boot.py profile compare`",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="build images before measuring sizes in `boot.py profile compare`",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON output for `boot.py profile list`",
    )
    parser.add_argument(
        "--scripted",
        action="store_true",
        help="run the full offline 11-step scripted Agent System demo in QEMU (`demo agents --scripted`)",
    )
    parser.add_argument("--mode", choices=MODES, default="ok")
    parser.add_argument(
        "--version",
        default="v1.0",
        help="release version tag for `release` action (default: v1.0)",
    )
    parser.add_argument(
        "--format",
        choices=["iso", "img"],
        default="iso",
        help="output format for `iso` action: real UEFI El Torito `.iso` (default) or raw GPT `.img`",
    )
    parser.add_argument(
        "--bus",
        choices=["ahci", "nvme", "virtio"],
        default="ahci",
        help="virtual hard disk bus for `vm-install` / `vm-boot` (default: ahci SATA)",
    )
    parser.add_argument(
        "--disk-mib",
        type=int,
        default=vm_installer.DEFAULT_DISK_MIB,
        help="blank target virtual disk size in MiB for `vm-install` / `vm-live` (default: 256)",
    )
    parser.add_argument(
        "--extra-disk-mib",
        type=int,
        default=None,
        help="optional second blank disk size in MiB for `vm-live` multi-disk testing",
    )
    parser.add_argument(
        "--extra-bus",
        choices=["ahci", "nvme", "virtio"],
        default="nvme",
        help="bus for the optional second blank disk in `vm-live` (default: nvme)",
    )
    parser.add_argument(
        "--wizard",
        action="store_true",
        help="run automated end-to-end 7-step graphical installer verification in `vm-install`",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="after `vm-install` completes and verifies the installed disk, boot the installed VM graphically",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="output path for standalone UEFI GPT live USB/disk image in `iso` action",
    )
    parser.add_argument(
        "--wifi-domain",
        default=None,
        help=(
            "optional directory from `tools/build_wifi_driver_domain.py` containing local "
            "`bzImage` + `initramfs.cpio.gz` to embed into `/var/pkg/` of the Live ISO"
        ),
    )
    parser.add_argument(
        "--secure-boot-keys",
        default=None,
        help=(
            "optional Secure Boot key directory from `tools/secure_boot.py keygen` (`db.key`, "
            "`db.crt`, `db.der`) to seal & sign the Live ISO with Microsoft-signed `shim` + MOK"
        ),
    )
    parser.add_argument(
        "--shim-dir",
        default="/usr/lib/shim",
        help="directory containing host Microsoft-signed `shimx64.efi.signed` and `mmx64.efi` (default: /usr/lib/shim)",
    )
    parser.add_argument(
        "--display",
        choices=["auto", "gtk", "sdl", "vnc"],
        default="auto",
        help="display backend for `gui` action (auto prefers gtk -> sdl -> vnc)",
    )
    parser.add_argument(
        "--vnc-port",
        type=int,
        default=5900,
        help="TCP port for VNC display when using `gui` with vnc backend (default: 5900)",
    )
    parser.add_argument(
        "--disk",
        default=None,
        help="persistent RusticFS root disk path for `gui` (created on first run, user files & snapshots preserved across reboots)",
    )
    parser.add_argument(
        "--fat-disk",
        default=None,
        help="optional host FAT32 disk image attached via PCIe NVMe and auto-mounted at `/mnt/fat` in `gui`",
    )
    parser.add_argument(
        "--public-web",
        action="store_true",
        help="seed `/etc/ssl/ca-bundle.pem` with host public Root CAs (ISRG/DigiCert/GTS) and enable CMOS/RTC TLS validation in `gui`",
    )
    parser.add_argument(
        "--llm-url",
        default=None,
        help="optional HTTPS OpenAI-compatible Chat Completions URL seeded into `/etc/assistant/endpoint.txt` for RusticOS Copilot (`[AI]`)",
    )
    parser.add_argument(
        "--agents",
        action="store_true",
        help=(
            f"enable persistent agent mode in `gui`: formats a {gui_launcher.AGENTS_DISK_SIZE_MIB} MiB "
            f"RusticFS disk and attaches the host MCP bridge socket (default: {gui_launcher.DEFAULT_AGENTS_MCP_SOCKET})"
        ),
    )
    parser.add_argument(
        "--mcp-socket",
        default=None,
        help=(
            "Unix domain socket path for the host MCP bridge in `gui --agents` "
            f"(default: {gui_launcher.DEFAULT_AGENTS_MCP_SOCKET})"
        ),
    )
    parser.add_argument(
        "--memory",
        type=int,
        default=DEFAULT_MEMORY_MIB,
        help=f"guest RAM in MiB, 256..{MAX_MEMORY_MIB} in 256 MiB steps (#48); the "
        f"reference `test` suite stays at {DEFAULT_MEMORY_MIB} MiB",
    )
    parser.add_argument("--timeout", type=float, default=30)
    return parser


def resolve_profile_arg(args, parser=None):
    """Resolve optional `--profile` / `--profile-file` into a validated `ImageProfile` or None."""
    if args.profile is not None and args.profile_file is not None:
        msg = "specify at most one of --profile and --profile-file"
        if parser is not None:
            parser.error(msg)
        raise ValueError(msg)
    spec = args.profile_file if args.profile_file is not None else args.profile
    if spec is None:
        return None
    return image_profiles.load_profile(spec)


def resolve_effective_mode(args, profile_obj=None):
    """Resolve the effective boot mode, preserving legacy behavior when `profile_obj` is None."""
    if profile_obj is not None and args.mode == "ok" and args.action in ("image", "run", "iso", "release"):
        return profile_obj.base_mode
    if (
        args.action in ("gui", "demo", "iso", "release", "vm-install", "vm-boot", "vm-live")
        and args.mode == "ok"
    ):
        return "desktop"
    return args.mode


def format_profile_table(profiles):
    """Format a compact human-readable table of official + example profiles."""
    header = (
        f"{'PROFILE':<16} {'KIND':<9} {'MODE':<9} {'CLEAN':<6} "
        f"{'AI':<4} {'MCP':<4} {'UI':<4} {'APPS':<8} {'RAM':<6} NAME"
    )
    rows = [header, "-" * len(header)]
    for prof in profiles:
        kind = "example" if prof.is_example else "official"
        clean = "yes" if prof.is_clean_edition else "no"
        ai = "on" if (prof.features["ai_local"] or prof.features["assistant"]) else "off"
        mcp = "on" if prof.features["mcp"] else "off"
        ui = "on" if prof.features["ui"] else "off"
        apps = f"{len(prof.native_apps)}+{len(prof.standalone_apps)}"
        rows.append(
            f"{prof.id:<16} {kind:<9} {prof.base_mode:<9} {clean:<6} "
            f"{ai:<4} {mcp:<4} {ui:<4} {apps:<8} {prof.min_ram_mib:<6} {prof.name}"
        )
    return "\n".join(rows)


def handle_profile_action(args, parser=None):
    """Execute `boot.py profile list|verify|compare` and return `(exit_code, output_text)`."""
    sub = args.target or "list"
    if sub not in ("list", "verify", "compare"):
        msg = f"unsupported profile subcommand: {sub!r} (expected list, verify, or compare)"
        if parser is not None:
            parser.error(msg)
        raise ValueError(msg)

    if sub == "list":
        profiles = image_profiles.list_profiles()
        if args.json:
            payload = [prof.to_summary_dict() for prof in profiles]
            return 0, json.dumps(payload, indent=2)
        return 0, format_profile_table(profiles)

    if sub == "verify":
        profile_obj = resolve_profile_arg(args, parser=parser)
        if profile_obj is None:
            msg = "`profile verify` requires --profile <name|path> or --profile-file <path>"
            if parser is not None:
                parser.error(msg)
            raise ValueError(msg)
        report = image_profiles.audit_cargo_dependencies(profile_obj)
        return (0 if report["ok"] else 1), json.dumps(report, indent=2)

    # sub == "compare"
    specs = args.profiles
    if not specs or len(specs) < 2:
        msg = "`profile compare` requires `--profiles <p1> <p2> [...]`"
        if parser is not None:
            parser.error(msg)
        raise ValueError(msg)
    report = image_profiles.compare_profiles(specs, build_images=args.build)
    return 0, json.dumps(report, indent=2)


if __name__ == "__main__":
    parser = build_parser()
    args = parser.parse_args()
    if args.action == "profile":
        code, output_text = handle_profile_action(args, parser=parser)
        print(output_text)
        raise SystemExit(code)
    if not 1 <= args.timeout <= 300:
        parser.error("timeout must be between 1 and 300 seconds")
    if args.action in ("gui", "demo", "vm-boot", "vm-live") and not 5900 <= args.vnc_port <= 65535:
        parser.error("--vnc-port must be between 5900 and 65535")
    profile_obj = resolve_profile_arg(args, parser=parser)
    effective_mode = resolve_effective_mode(args, profile_obj=profile_obj)
    fixed = args.action == "test" or not memory_supported(effective_mode, args.memory)
    if (
        args.action not in ("vm-install", "vm-boot", "vm-live")
        and args.memory != DEFAULT_MEMORY_MIB
        and fixed
    ):
        parser.error(
            f"--memory {args.memory} is not available for `{args.action} --mode {effective_mode}`; "
            "use tools/memory_profiles_test.py or `run --mode ok|block-*|shell`"
        )
    if args.action == "image":
        print(build(effective_mode, args.memory, profile=profile_obj))
    elif args.action == "run":
        result = run(
            build(effective_mode, args.memory, profile=profile_obj),
            args.timeout,
            memory=args.memory,
        )
        print(result)
        raise SystemExit(
            {"success": 0, "panic": 1, "fatal": 1, "exception": 1, "timeout": 124}.get(
                result["outcome"], 2
            )
        )
    elif args.action == "gui":
        raise SystemExit(
            gui_launcher.run(
                display=args.display,
                vnc_port=args.vnc_port,
                memory=args.memory,
                disk=args.disk,
                fat_disk=args.fat_disk,
                public_web=args.public_web,
                llm_url=args.llm_url,
                agents=args.agents,
                mcp_socket=args.mcp_socket,
            )
        )
    elif args.action == "demo":
        if args.target not in (None, "agents"):
            parser.error(f"unsupported demo target: {args.target!r} (expected 'agents')")
        if args.scripted:
            raise SystemExit(
                agent_demo.run_scripted_demo(
                    timeout=args.timeout if args.timeout != 30 else 180.0,
                    memory=args.memory,
                )
            )
        raise SystemExit(
            agent_demo.run_interactive_demo(
                display=args.display,
                vnc_port=args.vnc_port,
                memory=args.memory,
                disk=args.disk,
                mcp_socket=args.mcp_socket,
                public_web=args.public_web,
                llm_url=args.llm_url,
            )
        )
    elif args.action == "iso":
        if args.format == "img":
            if args.wifi_domain is not None or args.secure_boot_keys is not None:
                parser.error("--wifi-domain and --secure-boot-keys are only supported with `--format iso`")
            print(
                iso_builder.build_live_image(
                    mode=effective_mode, output_path=args.output, profile=profile_obj
                )
            )
        else:
            print(
                iso_builder.build_bootable_iso(
                    mode=effective_mode,
                    output_path=args.output,
                    wifi_domain_dir=args.wifi_domain,
                    secure_boot_keys_dir=args.secure_boot_keys,
                    shim_dir=args.shim_dir,
                    profile=profile_obj,
                )
            )
    elif args.action == "release":
        result = iso_builder.build_release_kit(
            version=args.version,
            mode=effective_mode,
            output_dir=args.output,
            profile=profile_obj,
        )
        print(f"Release kit {args.version} verified in {result['output_dir']}:")
        print(f"  ISO:       {result['iso']}")
        print(f"  USB IMG:   {result['img']}")
        print(f"  Checksums: {result['checksums']}")
        print(f"  Manifest:  {result['manifest']}")
    elif args.action == "vm-install":
        vm_mem = (
            vm_installer.DEFAULT_VM_MEMORY_MIB
            if args.memory == DEFAULT_MEMORY_MIB
            else args.memory
        )
        if args.wizard:
            vm_installer.verify_graphical_wizard_install(
                iso_path=args.output,
                disk_dir=args.disk,
                memory_mib=vm_mem,
                timeout=max(args.timeout, 120.0),
            )
        else:
            disk_path, _ = vm_installer.install_from_iso_in_vm(
                iso_path=args.output,
                disk_path=args.disk,
                disk_mib=args.disk_mib,
                bus=args.bus,
                memory_mib=vm_mem,
                timeout=max(args.timeout, 90.0),
            )
            vm_installer.verify_installed_disk_boot(
                disk_path,
                bus=args.bus,
                memory_mib=vm_mem,
                timeout=max(args.timeout, 60.0),
            )
            if args.gui:
                raise SystemExit(
                    vm_installer.launch_installed_vm_gui(
                        disk_path,
                        bus=args.bus,
                        display=args.display,
                        vnc_port=args.vnc_port,
                        memory_mib=vm_mem,
                    )
                )
    elif args.action == "vm-live":
        vm_mem = (
            vm_installer.DEFAULT_VM_MEMORY_MIB
            if args.memory == DEFAULT_MEMORY_MIB
            else args.memory
        )
        raise SystemExit(
            vm_installer.launch_live_wizard_gui(
                iso_path=args.output,
                disk_path=args.disk,
                disk_mib=args.disk_mib,
                bus=args.bus,
                extra_disk_mib=args.extra_disk_mib,
                extra_bus=args.extra_bus,
                display=args.display,
                vnc_port=args.vnc_port,
                memory_mib=vm_mem,
            )
        )
    elif args.action == "vm-boot":
        vm_mem = (
            vm_installer.DEFAULT_VM_MEMORY_MIB
            if args.memory == DEFAULT_MEMORY_MIB
            else args.memory
        )
        disk_path = args.disk or str(iso_builder.ROOT / "artifacts/live/rustic-pc-disk.raw")
        raise SystemExit(
            vm_installer.launch_installed_vm_gui(
                disk_path,
                bus=args.bus,
                display=args.display,
                vnc_port=args.vnc_port,
                memory_mib=vm_mem,
            )
        )
    else:
        suite(args.timeout)
