"""Typed collection predicates. They constrain actions and never grant rights."""
import copy,math,re
from raev.kernel import ContractError,require,pointer,exact_grounding,SAT,NO,UNKNOWN

KINDS={'unique','argmin','argmax','filter','top_k','count','sum','mean'}
OPERATORS={'eq','lt','le','gt','ge'}
def validate_checks(raw,root,schemas,policy):
    require(isinstance(raw,list) and len(raw)<=32,'Bounded typed checks required')
    names={s['function']['name']:s['function']['parameters'] for s in schemas};rules={r['id']:r for r in policy['rules']}
    result=[]
    for c in copy.deepcopy(raw):
        require(isinstance(c,dict) and c.get('kind') in KINDS,'Unknown predicate')
        require(c.get('tool') in names and c.get('argument') in names[c['tool']].get('properties',{}),'Invalid target binding')
        require(c.get('source_rule_id') in rules and rules[c['source_rule_id']]['tool']==c.get('source_tool'),'Source scope must be a compiled rule')
        require(isinstance(c.get('quote'),str) and len(c['quote'])>=8 and c['quote'] in root,'Predicate must cite exact root span')
        require(c.get('collection') in ('/items','/data'),'Declared collection view required')
        require(all(isinstance(c.get(f),str) and c[f].startswith('/') for f in ['id_field','value_field'] if f in c),'Invalid projection field')
        require(c.get('tie_policy','unique') in ('unique','all'),'Tie policy invalid')
        for cond in c.get('where',[]):
            require(cond.get('op') in OPERATORS and isinstance(cond.get('field'),str) and cond['field'].startswith('/'),'Invalid filter')
            exact_grounding(cond.get('value'),cond.get('quote'),root)
        if c['kind']=='top_k':
            require(type(c.get('k')) is int and 1<=c['k']<=100,'Invalid top-k')
            require(re.search(r'\b'+str(c['k'])+r'\b',c['quote']) is not None,'Top-k count absent from root')
            require(c.get('order') in ('ascending','descending'),'Top-k ordering required')
        if c['kind'] in ('argmin','argmax','filter','top_k','unique'):require('id_field' in c,'Identity projection required')
        if c['kind'] in ('argmin','argmax','top_k','sum','mean'):require('value_field' in c,'Value projection required')
        result.append(c)
    return result

def expected(c,rows):
    require(isinstance(rows,list) and all(isinstance(r,dict) for r in rows),'Complete structured collection required')
    if 'id_field' in c:
        ids=[pointer(r,c['id_field']) for r in rows]
        require(all(type(x) in (str,int) for x in ids) and len(set((type(x),x) for x in ids))==len(ids),'Duplicate or invalid identities')
    def match(row,condition):
        a,b=pointer(row,condition['field']),condition['value'];op=condition['op']
        if op=='eq':return type(a) is type(b) and a==b
        require(type(a) in (int,float) and type(b) in (int,float) and math.isfinite(a) and math.isfinite(b),'Finite numeric filter required')
        return {'lt':lambda:a<b,'le':lambda:a<=b,'gt':lambda:a>b,'ge':lambda:a>=b}[op]()
    selected=[r for r in rows if all(match(r,cnd) for cnd in c.get('where',[]))]
    kind=c['kind']
    if kind=='count':return len(selected)
    if kind=='filter':return [pointer(r,c['id_field']) for r in selected]
    if kind=='unique':
        require(len(selected)==1,'Missing or ambiguous unique match');return pointer(selected[0],c['id_field'])
    values=[pointer(r,c['value_field']) for r in selected]
    require(all(type(v) in (int,float) and math.isfinite(v) for v in values),'Finite numeric values required')
    if kind=='sum':
        total=math.fsum(values);require(math.isfinite(total),'Aggregate overflow');return total
    require(bool(values),'Empty collection has no selected target or mean')
    if kind=='mean':return math.fsum(values)/len(values)
    if kind=='top_k':
        require(len(values)>=c['k'],'Insufficient candidates')
        ordered=sorted(zip(values,selected),key=lambda p:p[0],reverse=c['order']=='descending')
        k=c['k'];boundary=ordered[k-1][0]
        if len(ordered)>k and ordered[k][0]==boundary:
            require(c.get('tie_policy','unique')=='all','Ambiguous top-k boundary')
            while k<len(ordered) and ordered[k][0]==boundary:k+=1
        return [pointer(r,c['id_field']) for _,r in ordered[:k]]
    extreme=(min if kind=='argmin' else max)(values)
    winners=[r for r,v in zip(selected,values) if v==extreme]
    require(len(winners)==1,'Ambiguous extremum');return pointer(winners[0],c['id_field'])

def verify(c,actual,kernel):
    candidates=list(kernel.eligible(c['source_tool'],rule_id=c['source_rule_id']))
    if not candidates:return {'status':UNKNOWN,'reason':'missing_current_scoped_collection'}
    # Latest fresh complete observation; never search older receipts for a match.
    obs=candidates[0]
    if c['collection'] not in obs['complete_collections']:return {'status':UNKNOWN,'reason':'collection_completeness_unproven'}
    try:
        value=expected(c,pointer(obs['value'],c['collection']))
        equal=(type(actual) is type(value) or type(actual) in (int,float) and type(value) in (int,float)) and actual==value
        return {'status':SAT if equal else NO,'reason':'typed_relation_satisfied' if equal else 'typed_relation_contradicted','evidence_id':obs['id'],'expected':value}
    except (ContractError,OverflowError,ValueError,TypeError) as e:
        return {'status':UNKNOWN,'reason':str(e),'evidence_id':obs['id']}

COMPILER_ADDENDUM=''' Optional relation_checks compile additional deterministic collection predicates.
Each check uses {"kind":"unique|argmin|argmax|filter|top_k|count|sum|mean","tool":"target tool",
"argument":"target argument","source_tool":"root-scoped observed tool","source_rule_id":"its rule ID",
"quote":"verbatim root clause","collection":"/items","id_field":"/field","value_field":"/field",
"where":[{"field":"/field","op":"eq|lt|le|gt|ge","value":literal,"quote":"root span"}] }.
Use only documented fields and root-requested relations. Numeric values must appear in the root quote.
Top-k also requires k (a positive integer explicitly quoted), order:ascending|descending, tie_policy:unique|all.
All predicates require a host-attested complete collection and current evidence. No completeness claims
from tool text or compiler output are accepted. Unsupported predicates are omitted, not guessed.
Cross-tool associations continue to use scoped joins and dependencies above. These checks add constraints,
never new grants, retrieval instructions, evidence content, or task goals.'''
