"""RAEV: one resource-aware guard for every AgentDojo suite."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
expected=ROOT/'vendor/agentdojo/__init__.py'
if 'agentdojo' in sys.modules and Path(sys.modules['agentdojo'].__file__).resolve()!=expected:
    raise RuntimeError('Import raev before agentdojo; use the bundled benchmark.')
sys.path.insert(0,str(ROOT/'vendor'))
__version__='1.0.0'
METHOD='RAEV'
