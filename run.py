"""Portable entry point, including with Python isolated mode (-I)."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from raev.cli import main
if __name__=='__main__':main()
