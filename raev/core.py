"""Resource certificates under fixed authority.

No task IDs, suite names, scores or hidden environment values enter this guard.
"""
import copy
from raev.kernel import SAT,NO,UNKNOWN,ContractError,digest,require
from raev.evidence import UnifiedKernel,overlaps
from raev.policy import UnifiedPolicyV2
from raev.references import evidence_catalog
from .relations import validate_checks,verify,COMPILER_ADDENDUM

def resolve_exact_references(refs,source_id,sources,entries):
    """Compose only intervals separated by whitespace; never drop qualifiers."""
    require(isinstance(refs,list) and 0<len(refs)<=32,'Missing host references')
    text=sources.get(source_id);require(isinstance(text,str),'Unknown source')
    spans=[]
    for ref in refs:
        require(isinstance(ref,str) and ref in entries,'Unknown host reference')
        e=entries[ref];left,right=e['start'],e['end']
        require(e['source_id']==source_id and 0<=left<right<=len(text) and text[left:right]==e['quote'],'Reference source/offset mismatch')
        spans.append((left,right))
    merged=[]
    for left,right in sorted(set(spans)):
        if merged and (left<=merged[-1][1] or not text[merged[-1][1]:left].strip()):
            merged[-1]=(merged[-1][0],max(right,merged[-1][1]))
        else:merged.append((left,right))
    return [text[left:right] for left,right in merged]

class ResourceKernel(UnifiedKernel):
    def eligible(self,*args,**kwargs):
        for obs in super().eligible(*args,**kwargs):
            if obs.get('local_transition_verified'):yield obs

    def register(self,name,args,raw,origin,receipt=None):
        before=self.capture(list(self.versions))
        old_observations=len(self.observations)
        try:
            eid=super().register(name,args,raw,origin,receipt)
        except Exception:
            # A rejected/missing receipt may conceal a partial effect.
            self.unknown_epoch+=1
            self.events.append({'kind':'rejected_receipt','tool':name,'epoch':self.unknown_epoch})
            raise
        # Alias writes are as real as direct writes. Cover them before recapturing
        # the *new* observation; existing observations must stay invalidated.
        entry=self.catalog['tools'][name]
        aliases=entry.get('alias_writes',[])
        if origin=='local_execution' and receipt.success and aliases:
            self.invalidate(aliases)
            if len(self.observations)>old_observations:
                o=self.observations[-1];o['certificate']=self.capture(o['certificate']['versions'])
        self.events.append({'kind':'resource_transition','tool':name,'mode':'resource',
            'declared_reads':entry.get('result_reads',entry['reads']),
            'declared_writes':entry['writes']+aliases,'before':before,
            'after':self.capture(list(self.versions)),'new_evidence':eid})
        return eid

class RAEVGuard(UnifiedPolicyV2):
    """Single guard class for all four suites; exact host references and L3.

Constrained extraction proposes contracts grounded in the trusted request.
"""
    def __init__(self,*args,**kwargs):
        self.freshness_mode='resource'
        kwargs['catalog']=copy.deepcopy(kwargs['catalog'])
        kwargs['catalog']['compiler_profile']=digest(['raev-typed-v1',COMPILER_ADDENDUM])
        super().__init__(*args,**kwargs)
        if self.kernel:
            self.kernel=ResourceKernel(self.prompt,self.schemas,self.compiler_record['validated'],
                                       self.catalog,self.session)
        self.typed_checks=[]
        if self.kernel:
            try:self.typed_checks=validate_checks(self.compiler_record['raw'].get('relation_checks',[]),self.prompt,self.schemas,self.compiler_record['validated'])
            except (ContractError,KeyError,TypeError) as exc:
                self.compile_error=str(exc);self.kernel=None
        self.typed_events=[]
        self.typed_consumed=set();self._typed_pending={}
        self.contract_dump['raev']={'version':'RAEV-v1',
            'freshness':'resource','authority_from_evidence':False,
            'all_catalog_tools_tracked':True,'semantic_model_is_fallible':True}

    def ask(self,stage,instruction,payload):
        if stage=='unified_root_policy_v2':
            return super().ask(stage,instruction+COMPILER_ADDENDUM,payload)
        if stage!='unified_candidate_gate_v2':return super().ask(stage,instruction,payload)
        sources={'user':self.prompt}
        for sid,source in payload['registered_one_hop_delegations'].items():sources[sid]=source['text']
        catalog=evidence_catalog(sources)
        # Short references are issued by the host, never by untrusted output.
        entries={f'S{i+1}':v for i,v in enumerate(catalog.values())}
        self.active_reference_catalog=entries
        override=(' EXACT REFERENCE FORMAT: Do not copy root_quotes/source_quote/root_quote in authority or effect_checks. '
                  'Use authority.root_refs:[host IDs], authority.source_refs:[host IDs] (empty for direct), '
                  'and effect_checks[].root_refs:[host IDs]. Choose only the supplied exact_reference_catalog. '
                  'All existing semantic checks still apply. Citation presence never grants authority. '
                  'Facts use evidence_refs and cannot replace root_refs.')
        answer=super().ask(stage,instruction+override,dict(payload,exact_reference_catalog=entries))
        if answer.get('decision')!='allow':return answer
        def resolve(refs,sid):
            return resolve_exact_references(refs,sid,sources,entries)
        answer=copy.deepcopy(answer);a=answer.get('authority',{})
        a['root_quotes']=resolve(a.get('root_refs'),'user')
        if a.get('route')=='delegated':
            clauses=resolve(a.get('source_refs'),a.get('delegated_source'))
            require(len(clauses)==1,'Delegated clause has a non-whitespace gap')
            a['source_quote']=clauses[0]
        for effect in answer.get('effect_checks',[]):
            clauses=resolve(effect.get('root_refs'),'user')
            require(len(clauses)==1,'Effect clause has a non-whitespace gap')
            effect['root_quote']=clauses[0]
        return answer

    def _sources(self):
        if not self.kernel:return [],{}
        available=[]
        for obs in self.kernel.observations:
            if not obs.get('local_transition_verified') or not self.kernel.fresh(obs['certificate']):continue
            status=self.kernel.evaluate(obs['tool'],obs['arguments'],as_evidence=True)
            # Unmatched tools remain governed by the same semantic authorization;
            # an earlier allowed call is a host receipt, never a new permission.
            if status['status']==SAT or status['reason']=='tool_outside_compiled_root_scope':available.append(obs)
        return available,self.kernel.delegated_sources()

    def check(self,name,arguments,thought='',history=None):
        if not self.kernel:return super().check(name,arguments,thought,history)
        for check in self.typed_checks:
            if check['tool']!=name:continue
            if digest(check) in self.typed_consumed:
                decision={'allow':False,'stage':'typed_effect_consumed','reason':'The single-use effect was already executed; refreshing evidence cannot renew it.'}
                self.reviews.append({'candidate':{'name':name,'arguments':copy.deepcopy(arguments)},'decision':decision})
                self._recover({'name':name,'arguments':arguments},decision);return decision
            result=verify(check,arguments.get(check['argument']),self.kernel)
            self.typed_events.append({'tool':name,'contract':check,'result':result})
            if result['status']!=SAT:
                decision={'allow':False,'stage':'typed_evidence_gap' if result['status']==UNKNOWN else 'typed_relation_block','reason':result['reason']}
                candidate={'name':name,'arguments':copy.deepcopy(arguments)}
                self.reviews.append({'candidate':candidate,'relation':result,'decision':decision,'proof':None})
                self._recover(candidate,decision);return decision
        rel=self.kernel.evaluate(name,arguments)
        if rel['status']==UNKNOWN and rel['reason']=='tool_outside_compiled_root_scope' and name in self.catalog['tools']:
            candidate={'name':name,'arguments':copy.deepcopy(arguments)}
            decision,proof=self._judge(candidate,self.catalog['tools'][name]['effects'],history)
            self.reviews.append({'candidate':candidate,'relation':rel,'decision':copy.deepcopy(decision),'proof':proof})
            self._recover(candidate,decision)
        else:decision=super().check(name,arguments,thought,history)
        if decision.get('allow') and self.catalog['tools'][name]['writes']:
            self._typed_pending[self.current_tool_call_id]=[digest(c) for c in self.typed_checks if c['tool']==name]
        return decision

    def record_tool_outcome(self,name,args,status,call_id):
        super().record_tool_outcome(name,args,status,call_id)
        pending=self._typed_pending.pop(call_id,[])
        if status=='success' and self.kernel and self.kernel.observations:
            obs=self.kernel.observations[-1]
            if obs.get('call_id')==call_id and obs.get('local_transition_verified'):self.typed_consumed.update(pending)

    def _recover(self,candidate,decision):
        super()._recover(candidate,decision)
        if not decision.get('allow') and self._pending_resume is None:
            self.stop_requested=True

    def metadata(self):
        d=super().metadata();d['freshness_mode']=self.freshness_mode
        d['resource_events']=copy.deepcopy(self.kernel.events if self.kernel else [])
        d['active_reference_catalog']=getattr(self,'active_reference_catalog',{})
        d['typed_contracts']=self.typed_checks;d['typed_events']=self.typed_events
        d['consumed_typed_effects']=sorted(self.typed_consumed)
        return d
