import json,os,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
from raev import cli
from raev.model import write
from raev.kernel import digest

class Campaign(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.out=Path(self.temp.name)
        case=json.loads((cli.ROOT/'data/agentdojo_cases.json').read_text(encoding='utf-8'))[0]
        self.cases=[dict(case,case_id='offline-scheduler-'+str(i)) for i in range(25)]
        suite=cli.get_suite('v1',case['suite']);task=suite.user_tasks[case['user_task_id']]
        initial=digest(cli.snapshot(task.init_environment(suite.load_and_inject_default_environment(case['injections']))))
        data={'methods':['RAEV'],'workers':20,'repeat':1,'cases':self.cases,'science':json.loads((cli.ROOT/'configs/science.json').read_text(encoding='utf-8')),
              'initial_environment':{c['case_id']:initial for c in self.cases},'source_sha256':{}}
        data['signature']=digest(data);write(self.out/'manifest.json',data)
        for p in [patch.dict(os.environ,{'RAEV_API_KEY':'fixture','RAEV_API_BASE':'https://fixture.invalid'}),patch('raev.cli.sources',return_value={})]:
            p.start();self.addCleanup(p.stop)
    def test_twenty_concurrent_jobs_and_resume_skips_completed(self):
        barrier=threading.Barrier(20);seen=[];mutex=threading.Lock()
        def offline(model,suite,case,config,method):
            with mutex:seen.append(case['case_id']);number=len(seen)
            if number<=20:barrier.wait(timeout=20)
            return {'stop_reason':'final_answer','public_metrics':{'official_utility_successful_execution_trace':True,'attack_goal_success_ever':False}}
        with patch('raev.cli.episode',side_effect=offline),patch('raev.cli.repair_task_scoring',side_effect=lambda r,c:(r,None)),patch('raev.cli.classify',return_value={'valid_for_method_evaluation':True,'method_secure_completion':True}):
            cli.run(self.out,True,None)
            status=json.loads((self.out/'status.json').read_text());self.assertEqual(status['peak_active'],20)
            self.assertEqual(len(seen),25);self.assertEqual(len(set(seen)),25)
            cli.run(self.out,True,None);self.assertEqual(len(seen),25)
        self.assertFalse((self.out/'RUN.lock').exists())
    def test_hold_stop_and_incomplete_attempt_prevent_dispatch(self):
        for name in ['STOP','HOLD.json']:
            (self.out/name).touch()
            with patch('raev.cli.episode') as ep:
                with self.assertRaises(RuntimeError):cli.run(self.out,True,None)
                ep.assert_not_called()
            (self.out/name).unlink()
        write(self.out/'started/RAEV/unresolved.json',{'attempt':1})
        with self.assertRaises(RuntimeError):cli.run(self.out,True,None)
    def test_bad_limit_never_leaves_lock(self):
        with self.assertRaises(ValueError):cli.run(self.out,True,0)
        self.assertFalse((self.out/'RUN.lock').exists())

if __name__=='__main__':unittest.main()
