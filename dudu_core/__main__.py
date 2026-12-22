"""包入口：python3 -m dudu_core serve | dudu …"""
import logging
import sys

from .cli import main as cli_main
from .loop import Kernel


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["serve"]:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        Kernel().serve_forever()
        return 0
    if args[:1] == ["dudu"]:
        args = args[1:]
    return cli_main(args)


if __name__ == "__main__":
    sys.exit(main())
