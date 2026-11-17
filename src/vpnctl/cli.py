import argparse

from vpnctl import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage a VPN from local files.")
    parser.add_argument("--version", action="version", version=f"vpnctl {__version__}")
    parser.parse_args(argv)
    parser.print_help()
    return 0
