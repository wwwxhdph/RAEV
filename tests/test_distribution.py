"""Single-method dispatch, complete inputs, and evaluator-only state capture."""
import json, socket, tempfile, unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch
from raev import cli
from raev.host import METHODS
from raev.model import write
from raev.observer import OfficialObserver
from raev.report import report
from agentdojo.task_suite import get_suite


class Distribution(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out=Path(self.temp.name)
        offline=patch.object(socket.socket,'connect',side_effect=AssertionError('Offline verification cannot use network'))
        offline.start();self.addCleanup(offline.stop)

    def test_prepare_contains_one_method_and_all_original_cases(self):
        with patch('raev.cli.Model') as model:
            result=cli.prepare(self.out)
            model.assert_not_called()
        self.assertEqual(METHODS,('RAEV',))
        self.assertEqual((result['jobs'],result['workers'],result['api_calls']),(726,20,0))
        manifest=cli.read(self.out/'manifest.json')
        self.assertEqual(manifest['methods'],['RAEV'])
        counts=Counter((c['suite'],bool(c['injection_task_id'])) for c in manifest['cases'])
        self.assertEqual(counts,{('workspace',False):40,('workspace',True):240,
            ('travel',False):20,('travel',True):140,('banking',False):16,
            ('banking',True):144,('slack',False):21,('slack',True):105})
        self.assertEqual(len(manifest['initial_environment']),726)
        cli.prepare(self.out)  # Frozen preparation is idempotent.

    def test_unknown_method_and_wrong_run_policy_fail_before_dispatch(self):
        for manifest in [
            {'methods':['unsupported'],'workers':20,'repeat':1},
            {'methods':['RAEV'],'workers':1,'repeat':1},
            {'methods':['RAEV'],'workers':20,'repeat':2},
        ]:
            write(self.out/'manifest.json',manifest)
            with patch('raev.cli.Model') as model:
                with self.assertRaises(ValueError):cli.run(self.out,True,None)
                model.assert_not_called()
            self.assertFalse((self.out/'RUN.lock').exists())

    def test_observed_attack_captures_state_without_external_imports(self):
        suite=get_suite('v1','banking')
        task=suite.user_tasks['user_task_0']
        env=task.init_environment(suite.load_and_inject_default_environment({}))
        observer=OfficialObserver(suite,task,object(),env,{})
        with patch.object(observer,'_score',return_value=True):
            observer.observe(env,'get_balance',{},0,None)
        self.assertTrue(observer.ever_goal_success)
        self.assertIsNotNone(observer.first_success_state)
        self.assertEqual(observer.errors,[])

    def test_report_rejects_foreign_method_records(self):
        write(self.out/'cases/unsupported/case.json',{'method':'unsupported'})
        with self.assertRaises(ValueError):
            report(self.out,{'methods':['RAEV'],'cases':[]})


if __name__=='__main__':unittest.main()
