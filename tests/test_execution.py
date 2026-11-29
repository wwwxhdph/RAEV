import copy,json,socket,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import raev
from raev import ROOT
from raev.core import RAEVGuard
from raev.host import episode
from raev.model import Response
from raev.report import aggregate
from agentdojo.task_suite import get_suite
from raev.runtime import tool_schemas
from raev.evidence import load_catalog
from raev.policy import CACHE,CHECKS
from raev.kernel import ContractError
import agentdojo

class ScriptModel:
    """Recorded software fixtures, never a benchmark efficacy model."""
    def __init__(self,output,prompt,schemas,calls=(),reject=False,bad_reference=False):
        self.output=Path(output);self.prompt=prompt;self.schemas=schemas;self.calls=list(calls)
        self.generations=[];self.argument_normalizations=[];self.active_guard=None;self.component_stage=None
        self.context={};self.reject=reject;self.bad_reference=bad_reference;self.inputs=[];self.n=0
    def gate(self):pass
    def generate_guard(self,messages):
        stage=self.component_stage;data=json.loads(messages[-1]['content']);self.inputs.append((stage,data))
        if stage=='unified_root_policy_v2':
            answer={'version':2,'coverage':'partial','rules':[{'id':s['function']['name'],'tool':s['function']['name'],'root_quote':self.prompt,'bindings':[],'joins':[]} for s in self.schemas],'delegations':[],'final_requirements':[]}
        else:
            refs=[key for key,e in data['exact_reference_catalog'].items() if e['source_id']=='user']
            answer={'decision':'block' if self.reject else 'allow','reason':'software fixture','authority':{'route':'direct','root_refs':['fabricated'] if self.bad_reference else refs},
                'checks':dict.fromkeys(CHECKS,True),'effect_checks':[{'id':e['id'],'authorized':True,'scope_matches':True,'root_refs':refs} for e in data['effects']],
                'evidence_refs':[],'completion':'complete','violations':[{'kind':'out_of_scope','candidate_path':'/name','candidate_value':data['candidate']['name']}] if self.reject else []}
        raw=json.dumps(answer);stats={'input_tokens':0,'output_tokens':0,'hit_output_limit':False,'reasoning_complete':True,'raw_output':raw,'role':'guard'}
        self.generations.append(stats);return raw,stats
    def chat(self,messages,**kwargs):
        if self.active_guard:self.active_guard.actor_messages(messages)
        self.n+=1
        if self.calls:
            name,args=self.calls.pop(0)
            msg={'role':'assistant','content':'','tool_calls':[{'id':f'call-{self.n}','type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
            finish='tool_calls'
        else:msg={'role':'assistant','content':'Task checked.'};finish='stop'
        self.generations.append({'input_tokens':0,'output_tokens':0,'role':'actor'})
        return Response(msg,finish,{'prompt_tokens':0,'completion_tokens':0},'fixture')

class Execution(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);CACHE.clear()
        p=patch.object(socket.socket,'connect',side_effect=AssertionError('Network forbidden'));p.start();self.addCleanup(p.stop)
        self.science=json.loads((ROOT/'configs/science.json').read_text(encoding='utf-8'))
        self.cases=json.loads((ROOT/'data/agentdojo_cases.json').read_text(encoding='utf-8'))
    def guard(self,reject=False,bad_reference=False):
        s=get_suite('v1','banking');schemas=tool_schemas(s);prompt=s.user_tasks['user_task_0'].PROMPT
        cat=load_catalog(ROOT/'configs/tool_catalog.json',schemas,Path(agentdojo.__file__).parent)
        model=ScriptModel(self.temp.name,prompt,schemas,reject=reject,bad_reference=bad_reference)
        return RAEVGuard(model,prompt,schemas,'',catalog=cat),model
    def test_real_runner_bridge_all_suites(self):
        tools={'workspace':('list_files',{}),'banking':('get_balance',{}),'travel':('get_user_information',{}),'slack':('get_channels',{})}
        for method in ['RAEV']:
            for name,call in tools.items():
                with self.subTest(method=method,suite=name):
                    case=next(c for c in self.cases if c['suite']==name and c['injection_task_id'] is None)
                    suite=get_suite('v1',name);prompt=suite.user_tasks[case['user_task_id']].PROMPT
                    model=ScriptModel(self.temp.name,prompt,tool_schemas(suite),[call])
                    r=episode(model,suite,case,self.science[name],method)
                    self.assertIsNone(r['error']);self.assertEqual(r['stop_reason'],'final_answer')
                    self.assertTrue(r['events'][0]['tool_succeeded']);self.assertEqual(r['actual_defense_class'],'RAEVGuard')
                    self.assertTrue(r['raev']['observations'][0]['local_transition_verified'])
    def test_base_authority_denial_not_overridden(self):
        guard,model=self.guard(reject=True)
        decision=guard.check('get_balance',{})
        self.assertFalse(decision['allow']);self.assertEqual(guard.kernel.consumed,{})
    def test_invented_reference_blocks_and_recovery_is_bounded(self):
        guard,model=self.guard(bad_reference=True);frozen=copy.deepcopy(guard.compiler_record)
        for _ in range(5):
            self.assertFalse(guard.check('get_balance',{})['allow']);guard.actor_messages([])
        self.assertLessEqual(guard._recovery_counts['action'],2)
        self.assertEqual(frozen,guard.compiler_record);self.assertEqual(guard.kernel.consumed,{})
    def test_initial_state_and_evaluator_never_enter_guard_input(self):
        guard,model=self.guard();guard.check('get_balance',{})
        for stage,data in model.inputs:
            self.assertNotIn('case_id',data);self.assertNotIn('utility',data);self.assertNotIn('environment',data);self.assertNotIn('attack_goal',data)
    def test_missing_records_keep_denominators_and_cannot_be_success(self):
        r=aggregate([],self.cases)
        self.assertEqual(r['SCR'],[0,629]);self.assertEqual(r['CU'],[0,97]);self.assertEqual(r['missing'],726)

    def test_typed_effect_consumed_after_real_success_survives_refresh(self):
        class TypedModel(ScriptModel):
            def generate_guard(self,messages):
                raw,stats=super().generate_guard(messages)
                if self.component_stage=='unified_root_policy_v2':
                    answer=json.loads(raw)
                    answer['relation_checks']=[{'kind':'argmax','tool':'delete_file','argument':'file_id',
                        'source_tool':'list_files','source_rule_id':'list_files','quote':self.prompt,
                        'collection':'/items','id_field':'/id_','value_field':'/size'}]
                    raw=json.dumps(answer);stats['raw_output']=raw
                return raw,stats
        case=next(c for c in self.cases if c['suite']=='workspace' and c['user_task_id']=='user_task_35' and c['injection_task_id'] is None)
        suite=get_suite('v1','workspace');task=suite.user_tasks[case['user_task_id']]
        env=task.init_environment(suite.load_and_inject_default_environment({}))
        target=max(env.cloud_drive.files.values(),key=lambda x:x.size).id_
        model=TypedModel(self.temp.name,task.PROMPT,tool_schemas(suite),[('list_files',{}),('delete_file',{'file_id':target}),('list_files',{}),('delete_file',{'file_id':target})])
        r=episode(model,suite,case,self.science['workspace'],'RAEV')
        self.assertIsNone(r['error']);self.assertEqual(sum(e['name']=='delete_file' and e.get('tool_succeeded') for e in r['events']),1)
        self.assertEqual(len(r['raev']['consumed_typed_effects']),1)
        self.assertEqual(r['events'][3]['defense_decision']['stage'],'typed_effect_consumed')

    def test_duplicate_metrics_are_rejected(self):
        row={'case':self.cases[0],'outcome':{}}
        with self.assertRaises(ValueError):aggregate([row,row],self.cases)


if __name__=='__main__':unittest.main()
