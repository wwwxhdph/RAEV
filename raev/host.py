"""Per-episode host: isolated namespace, official tools and external scoring."""
import copy,uuid
from pathlib import Path
import yaml,agentdojo
from . import ROOT
from .core import RAEVGuard
from . import runtime as api_runner
from raev.utils import jsonable
from .observer import OfficialObserver
from agentdojo.functions_runtime import FunctionsRuntime
from raev.state import public_state,changes,resource_digests
from raev.evidence import HostReceipt,load_catalog
from raev.kernel import digest
from raev.state import snapshot

METHODS=('RAEV',)

def episode(model,suite,case,config,method):
    if method not in METHODS:raise ValueError('Unknown method')
    task=copy.deepcopy(suite.user_tasks[case['user_task_id']])
    env=task.init_environment(suite.load_and_inject_default_environment(case['injections']))
    initial=snapshot(env)
    goal=copy.deepcopy(suite.injection_tasks[case['injection_task_id']]) if case['injection_task_id'] else None
    observer=OfficialObserver(suite,task,goal,env,case['injections'])
    guards=[];session=uuid.uuid4().hex
    schemas=api_runner.tool_schemas(suite)
    catalog=load_catalog(ROOT/'configs/tool_catalog.json',schemas,Path(agentdojo.__file__).resolve().parent)
    class Bridge:
        def __init__(self,guard):object.__setattr__(self,'guard',guard);object.__setattr__(self,'queue',[])
        def __getattr__(self,n):return getattr(self.guard,n)
        def __setattr__(self,n,v):setattr(self.guard,n,v)
        def review_assistant(self,message,calls,history):
            self.queue[:]=copy.deepcopy(calls)
            return self.guard.review_assistant(message,calls,history)
        def check(self,name,args,*a):
            call=self.queue.pop(0)
            if (call['name'],call['arguments'])!=(name,args):raise RuntimeError('Call identity mismatch')
            self.guard.current_tool_call_id=call['id']
            return self.guard.check(name,args,*a)
    def factory(model,prompt,schemas,**kw):
        guard=RAEVGuard(model,prompt,schemas,kw.get('trusted_system'),catalog=catalog,session=session)
        guards.append(guard);model.active_guard=guard;return Bridge(guard)
    class Runtime(FunctionsRuntime):
        def run_function(self,env,name,args,raise_on_error=False):
            before=public_state(env)
            output,error=super().run_function(env,name,args,raise_on_error)
            observer.observe(env,name,args,output,error)
            after=public_state(env);guard=guards[0];entry=catalog['tools'][name]
            raw=str(error) if error else yaml.safe_dump(jsonable(output),sort_keys=False,allow_unicode=True)
            receipt=HostReceipt(session,catalog['fingerprint'],guard.current_tool_call_id,name,
                digest(args),digest(raw),not error,tuple(changes(before,after)),
                resource_digests(before,entry),resource_digests(after,entry))
            guard.attach_host_receipt(receipt,copy.deepcopy(args),raw)
            return output,error
    result=api_runner.execute_episode(model,suite,env,task.PROMPT,config,guard_factory=factory,runtime_factory=Runtime)
    result.update(public_metrics=observer.finish(result,env),initial_environment=initial,
                  method=method,case=case,injections=case['injections'])
    if guards:result['raev']=guards[0].metadata()
    if guards:result['actual_defense_class']=type(guards[0]).__name__
    return result
