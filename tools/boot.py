# SPDX-License-Identifier: Apache-2.0
"""Build and test the RusticOS UEFI image from the repository root."""
import argparse
from boot_support import agent_demo, gui_launcher, iso_builder, vm_installer
from boot_support.image import DEFAULT_MEMORY_MIB, MAX_MEMORY_MIB, build, memory_supported
from boot_support.runner import run, suite
from boot_support.scenarios import MODES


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
        ],
    )
    parser.add_argument(
        "target",
        nargs="?",
        choices=["agents"],
        default=None,
        help="optional target for `demo` action (e.g. `boot.py demo agents [--scripted]`)",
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


if __name__ == "__main__":
    parser = build_parser()
    args = parser.parse_args()
    if not 1 <= args.timeout <= 300:
        parser.error("timeout must be between 1 and 300 seconds")
    if args.action in ("gui", "demo", "vm-boot", "vm-live") and not 5900 <= args.vnc_port <= 65535:
        parser.error("--vnc-port must be between 5900 and 65535")
    effective_mode = (
        "desktop"
        if args.action in ("gui", "demo", "iso", "release", "vm-install", "vm-boot", "vm-live")
        and args.mode == "ok"
        else args.mode
    )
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
        print(build(args.mode, args.memory))
    elif args.action == "run":
        result = run(build(args.mode, args.memory), args.timeout, memory=args.memory)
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
            print(iso_builder.build_live_image(mode=effective_mode, output_path=args.output))
        else:
            print(
                iso_builder.build_bootable_iso(
                    mode=effective_mode,
                    output_path=args.output,
                    wifi_domain_dir=args.wifi_domain,
                    secure_boot_keys_dir=args.secure_boot_keys,
                    shim_dir=args.shim_dir,
                )
            )
    elif args.action == "release":
        result = iso_builder.build_release_kit(
            version=args.version,
            mode=effective_mode,
            output_dir=args.output,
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
