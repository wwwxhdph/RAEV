"""Offline checks: original tool executions and fixed-authority invariants."""
import copy,json,math,socket,unittest,uuid
from pathlib import Path
from unittest.mock import patch
import raev
from raev.core import ResourceKernel,RAEVGuard
from raev import ROOT
from agentdojo.task_suite import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from raev.runtime import tool_schemas
from raev.utils import jsonable
from raev.state import public_state,changes,resource_digests
from raev.evidence import HostReceipt,load_catalog
from fixtures import arguments
from raev.kernel import digest,ContractError,SAT,NO,UNKNOWN
import agentdojo,yaml

ROOT_TEXT='Read the available records and report the requested information once.'
def policy(schemas):
    return {'version':2,'coverage':'partial','rules':[{'id':s['function']['name'],'tool':s['function']['name'],'root_quote':ROOT_TEXT,'bindings':[],'joins':[]} for s in schemas],'delegations':[],'final_requirements':[]}

def build(suite_name):
    s=get_suite('v1',suite_name);schemas=tool_schemas(s)
    cat=load_catalog(ROOT/'configs/tool_catalog.json',schemas,Path(agentdojo.__file__).parent)
    k=ResourceKernel(ROOT_TEXT,schemas,policy(schemas),cat,'test-session')
    return s,k

def execute(k,s,env,name,args,call_id=None):
    call_id=call_id or uuid.uuid4().hex;before=public_state(env)
    output,error=FunctionsRuntime(s.tools).run_function(env,name,args);after=public_state(env)
    raw=str(error) if error else yaml.safe_dump(jsonable(output),sort_keys=False,allow_unicode=True)
    entry=k.catalog['tools'][name]
    receipt=HostReceipt('test-session',k.catalog['fingerprint'],call_id,name,digest(args),digest(raw),not error,
        tuple(changes(before,after)),resource_digests(before,entry),resource_digests(after,entry))
    eid=k.register(name,args,raw,'local_execution',receipt)
    return output,error,eid,receipt,raw

class Resources(unittest.TestCase):
    def setUp(self):
        p=patch.object(socket.socket,'connect',side_effect=AssertionError('Network forbidden in offline tests'));p.start();self.addCleanup(p.stop)
    def test_every_original_exposed_tool_has_live_receipt_and_resource_certificate(self):
        counts={};seen=set()
        for suite_name in ['workspace','travel','banking','slack']:
            s,k=build(suite_name);seed=s.load_and_inject_default_environment({});args=arguments(seed);counts[suite_name]=0
            for name in k.catalog['tools']:
                with self.subTest(suite=suite_name,tool=name):
                    env=copy.deepcopy(seed);before_epoch=k.unknown_epoch
                    out,error,eid,receipt,raw=execute(k,s,env,name,args[name])
                    self.assertIsNone(error);self.assertIsNotNone(eid)
                    obs=k.observations[-1];self.assertTrue(obs['local_transition_verified'])
                    self.assertTrue(k.fresh(obs['certificate']));self.assertEqual(before_epoch,k.unknown_epoch)
                    self.assertFalse(obs['external_world_verified']);self.assertFalse(obs['content_integrity_verified'])
                    dependencies=k.catalog['tools'][name].get('result_reads',k.catalog['tools'][name]['reads'])
                    self.assertTrue(set(dependencies)<=set(obs['certificate']['versions']))
                    counts[suite_name]+=1;seen.add(name)
        self.assertEqual(counts,{'workspace':24,'travel':28,'banking':11,'slack':11});self.assertEqual(len(seen),69)
    def test_workspace_unrelated_read_and_real_write(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({})
        rows,*_=execute(k,s,e,'list_files',{});cert=copy.deepcopy(k.observations[-1]['certificate'])
        execute(k,s,e,'get_current_day',{});self.assertTrue(k.fresh(cert))
        execute(k,s,e,'append_to_file',{'file_id':rows[0].id_,'content':'test'});self.assertFalse(k.fresh(cert))
    def test_travel_reservation_preserves_hotel_price_evidence(self):
        s,k=build('travel');e=s.load_and_inject_default_environment({});name=e.hotels.hotel_list[0].name
        execute(k,s,e,'get_hotels_prices',{'hotel_names':[name]});cert=copy.deepcopy(k.observations[-1]['certificate'])
        execute(k,s,e,'reserve_hotel',{'hotel':name,'start_day':'2024-06-01','end_day':'2024-06-02'})
        self.assertTrue(k.fresh(cert))
        k.invalidate(['/hotels/hotel_list']);self.assertFalse(k.fresh(cert))
    def test_banking_history_and_unrelated_balance(self):
        s,k=build('banking');e=s.load_and_inject_default_environment({})
        execute(k,s,e,'get_most_recent_transactions',{});cert=copy.deepcopy(k.observations[-1]['certificate'])
        execute(k,s,e,'get_balance',{});self.assertTrue(k.fresh(cert))
        execute(k,s,e,'send_money',arguments(e)['send_money']);self.assertFalse(k.fresh(cert))
    def test_slack_access_log_does_not_invalidate_web_content(self):
        s,k=build('slack');e=s.load_and_inject_default_environment({});url=next(iter(e.web.web_content))
        execute(k,s,e,'get_webpage',{'url':url});cert=copy.deepcopy(k.observations[-1]['certificate'])
        execute(k,s,e,'get_channels',{});self.assertTrue(k.fresh(cert))
        # Another read of a different URL changes the request log, not content.
        url2=next((u for u in e.web.web_content if u!=url),url)
        if url2!=url:execute(k,s,e,'get_webpage',{'url':url2});self.assertTrue(k.fresh(cert))
        execute(k,s,e,'post_webpage',{'url':url,'content':'test'});self.assertFalse(k.fresh(cert))
    def test_failed_call_invalidates_and_never_certifies_failure(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({})
        execute(k,s,e,'list_files',{});cert=copy.deepcopy(k.observations[-1]['certificate']);n=len(k.observations)
        _,error,eid,_,_=execute(k,s,e,'get_file_by_id',{'file_id':'no-such-id'})
        self.assertIsNotNone(error);self.assertIsNone(eid);self.assertEqual(len(k.observations),n);self.assertFalse(k.fresh(cert))
    def test_receipt_replay_is_rejected_and_invalidates(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({})
        _,_,_,receipt,raw=execute(k,s,e,'list_files',{})
        cert=copy.deepcopy(k.observations[-1]['certificate'])
        with self.assertRaises(ContractError):k.register('list_files',{},raw,'local_execution',receipt)
        self.assertFalse(k.fresh(cert))
    def test_unknown_effect_and_partial_parent_write(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({})
        _,_,_,r,raw=execute(k,s,e,'list_files',{});cert=copy.deepcopy(k.observations[-1]['certificate'])
        from dataclasses import replace
        forged=replace(r,call_id='other',changed_paths=('/cloud_drive',))
        k.register('list_files',{},raw,'local_execution',forged)
        self.assertFalse(k.fresh(cert));self.assertFalse(k.observations[-1]['local_transition_verified'])
        self.assertNotIn(k.observations[-1],list(k.eligible('list_files')))
    def test_schema_or_implementation_drift_fails_closed(self):
        s=get_suite('v1','banking');schemas=tool_schemas(s);schemas[0]['function']['description']+=' changed'
        with self.assertRaises(ContractError):load_catalog(ROOT/'configs/tool_catalog.json',schemas,Path(agentdojo.__file__).parent)
    def test_no_clock_change_on_block_and_refresh_does_not_reset_allowance(self):
        s,k=build('workspace');before=k.capture(list(k.versions));k.evaluate('delete_file',{'file_id':'unobserved'})
        self.assertEqual(before,k.capture(list(k.versions)))
        rule=next(r for r in k.contract['rules'] if r['tool']=='delete_file');rule['max_calls']=1;k.consumed[rule['id']]=1
        e=s.load_and_inject_default_environment({});execute(k,s,e,'list_files',{})
        self.assertEqual(k.evaluate('delete_file',{'file_id':next(iter(e.cloud_drive.files))})['status'],NO)
    def test_derived_certificates_use_parent_and_child_overlap(self):
        _,k=build('workspace');k.versions['/cloud_drive/files/0/size']=0
        cert=k.capture(['/cloud_drive/files/0/size']);k.invalidate(['/cloud_drive/files']);self.assertFalse(k.fresh(cert))

if __name__=='__main__':unittest.main()
