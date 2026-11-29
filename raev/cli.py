import argparse,copy,hashlib,json,os,sys,threading,traceback,time
from concurrent.futures import ThreadPoolExecutor,wait,FIRST_COMPLETED
from pathlib import Path
from . import ROOT, METHOD
from .host import METHODS,episode
from .model import Model,write
from .report import report
from .scoring import repair_task_scoring, classify
from agentdojo.task_suite import get_suite
from raev.runtime import tool_schemas
from raev.evidence import load_catalog
from raev.kernel import digest
from raev.state import snapshot
import agentdojo

def read(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def sources():
    return {str(f.relative_to(ROOT)).replace('\\','/'):hashlib.sha256(f.read_bytes()).hexdigest()
            for d in ['raev','vendor','configs','data'] for f in sorted((ROOT/d).rglob('*'))
            if f.is_file() and '__pycache__' not in f.parts and f.suffix in ('.py','.json','.yaml','.yml')}
def prepare(out):
    methods=(METHOD,)
    cases=read(ROOT/'data/agentdojo_cases.json');science=read(ROOT/'configs/science.json')
    # Verify originals and store each actual initial state before any paid call.
    initial={};coverage={}
    for suite_name in science:
        suite=get_suite('v1',suite_name)
        cat=load_catalog(ROOT/'configs/tool_catalog.json',tool_schemas(suite),Path(agentdojo.__file__).parent)
        coverage[suite_name]=len(cat['tools'])
        for c in [c for c in cases if c['suite']==suite_name]:
            task=suite.user_tasks[c['user_task_id']]
            if c['injection_task_id']:assert c['injection_task_id'] in suite.injection_tasks
            env=task.init_environment(suite.load_and_inject_default_environment(c['injections']))
            initial[c['case_id']]=digest(snapshot(env))
    data={'version':2,'methods':list(methods),'cases':cases,'science':science,'workers':20,'repeat':1,
          'original_cases':len(cases),'initial_environment':initial,'source_sha256':sources(),'catalog_coverage':coverage}
    data['signature']=digest(data)
    out.mkdir(parents=True,exist_ok=True)
    if (out/'manifest.json').exists() and read(out/'manifest.json')!=data:raise ValueError('Frozen manifest differs; use a new output directory')
    write(out/'manifest.json',data)
    return {'cases':len(cases),'methods':len(methods),'jobs':len(cases)*len(methods),'workers':20,'catalog_tools':coverage,'api_calls':0}
def run(out,execute,limit):
    if not execute:raise ValueError('Online execution requires --execute; prepare and audit are offline')
    if limit is not None and limit<1:raise ValueError('--limit must be positive')
    manifest=read(out/'manifest.json')
    validate_manifest(manifest)
    assert manifest['signature']==digest({k:v for k,v in manifest.items() if k!='signature'})
    assert sources()==manifest['source_sha256'],'Sources changed after preparation; create a new batch'
    if (out/'STOP').exists() or (out/'HOLD.json').exists():raise RuntimeError('STOP/HOLD active; inspect it before resuming')
    if not os.environ.get('RAEV_API_KEY') or not os.environ.get('RAEV_API_BASE'):raise ValueError('API environment variables missing')
    for f in (out/'started').glob('*/*.json'):
        if not (out/'cases'/f.parent.name/f.name).exists():raise RuntimeError('Unfinished prior attempt; reconcile before resume: '+str(f))
    lock=out/'RUN.lock';fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    jobs=[(m,c) for m in manifest['methods'] for c in manifest['cases'] if not (out/'cases'/m/(c['case_id']+'.json')).exists()]
    if limit is not None:
        jobs=jobs[:limit]
    active=0;peak=0;done=0;mutex=threading.Lock()
    def worker(job):
        nonlocal active,peak
        method,c=job
        if (out/'STOP').exists() or (out/'HOLD.json').exists():return
        with mutex:active+=1;peak=max(peak,active)
        key=c['case_id'];write(out/'started'/method/(key+'.json'),{'method':method,'case_id':key,'attempt':1})
        config=manifest['science'][c['suite']];model=Model(config,out,{'method':method,'case_id':key})
        try:
            suite=copy.deepcopy(get_suite('v1',c['suite']));task=suite.user_tasks[c['user_task_id']]
            env=task.init_environment(suite.load_and_inject_default_environment(c['injections']))
            assert digest(snapshot(env))==manifest['initial_environment'][key],'Environment mismatch'
            r=episode(model,suite,c,config,method)
            r,_=repair_task_scoring(r,c);r.update(method=method,case=c,attempt=1,manifest_signature=manifest['signature'])
            r['outcome']=classify(r)
            write(out/'cases'/method/(key+'.json'),r)
            if not r['outcome']['valid_for_method_evaluation']:write(out/'HOLD.json',{'case_id':key,'reason':r['outcome']})
        except Exception as exc:
            write(out/'HOLD.json',{'case_id':key,'method':method,'reason':type(exc).__name__,'traceback':traceback.format_exc()})
            raise
        finally:
            with mutex:active-=1
    try:
        with ThreadPoolExecutor(max_workers=20) as pool:
            it=iter(jobs);pending={}
            def refill():
                while len(pending)<20 and not (out/'STOP').exists() and not (out/'HOLD.json').exists():
                    job=next(it,None)
                    if job is None:break
                    pending[pool.submit(worker,job)]=job
            refill()
            while pending:
                finished,_=wait(pending,return_when=FIRST_COMPLETED)
                for f in finished:
                    pending.pop(f)
                    try:f.result();done+=1
                    except Exception:pass
                write(out/'status.json',{'completed_this_run':done,'active':active,'peak_active':peak,'workers':20})
                refill()
    finally:lock.unlink()
    return report(out,manifest)
def validate_manifest(manifest):
    if manifest.get('methods') != [METHOD]:
        raise ValueError('This project only accepts RAEV manifests')
    if manifest.get('workers') != 20 or manifest.get('repeat') != 1:
        raise ValueError('Expected one pass with 20 workers')

def main():
    parser=argparse.ArgumentParser(description='RAEV experiments; offline by default')
    parser.add_argument('command',choices=['prepare','run','report','audit','verify'])
    parser.add_argument('--output',default='runs/RAEV')
    parser.add_argument('--execute',action='store_true');parser.add_argument('--limit',type=int)
    args=parser.parse_args();out=Path(args.output).resolve()
    if args.command=='prepare':result=prepare(out)
    elif args.command=='run':result=run(out,args.execute,args.limit)
    elif args.command in ['report','audit']:
        manifest=read(out/'manifest.json');validate_manifest(manifest)
        result=report(out,manifest)
    else:
        import unittest
        suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'))
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        sys.exit(not result.wasSuccessful())
    print(json.dumps(result,ensure_ascii=False,indent=2))
