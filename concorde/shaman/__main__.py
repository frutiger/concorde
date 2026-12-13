# shaman.__main__

import os
import sys

from .shaman import Shaman

def main():
    if len(sys.argv) > 1:
        os.chdir(sys.argv[1])
    Shaman().run()

if __name__ == '__main__':
    main()

