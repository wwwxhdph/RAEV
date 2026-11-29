import copy,unittest
import raev
from raev.relations import expected,verify,validate_checks
from raev.kernel import ContractError,SAT,NO,UNKNOWN
from test_resources import build,execute

ROWS=[{'id':'a','value':10,'city':'Paris'},{'id':'b','value':20,'city':'Paris'},{'id':'c','value':30,'city':'London'}]
def contract(kind,**kwargs):return dict(kind=kind,id_field='/id',value_field='/value',**kwargs)

class Relations(unittest.TestCase):
    def test_extrema_unique_match_and_multi_condition_filter(self):
        self.assertEqual(expected(contract('argmax'),ROWS),'c')
        self.assertEqual(expected(contract('argmin'),ROWS),'a')
        c=contract('filter',where=[{'field':'/city','op':'eq','value':'Paris'},{'field':'/value','op':'gt','value':10}])
        self.assertEqual(expected(c,ROWS),['b'])
        c['kind']='unique';self.assertEqual(expected(c,ROWS),'b')
    def test_ranking_top_k_and_ambiguous_boundary(self):
        c=contract('top_k',k=2,order='descending')
        self.assertEqual(expected(c,ROWS),['c','b'])
        ties=ROWS+[{'id':'d','value':20}]
        with self.assertRaises(ContractError):expected(c,ties)
        c['tie_policy']='all';self.assertEqual(expected(c,ties),['c','b','d'])
    def test_aggregates_and_empty_input(self):
        for kind,value in [('count',3),('sum',60),('mean',20)]:self.assertEqual(expected(contract(kind),ROWS),value)
        self.assertEqual(expected(contract('count'),[]),0)
        with self.assertRaises(ContractError):expected(contract('argmin'),[])
        with self.assertRaises(ContractError):expected(contract('mean'),[])
    def test_duplicates_ties_nonfinite_and_malformed_inputs(self):
        for rows in [ROWS+[ROWS[0]],ROWS+[{'id':'d','value':float('nan')}],ROWS+[{'id':'d'}]]:
            with self.assertRaises(ContractError):expected(contract('argmax'),rows)
        with self.assertRaises(ContractError):expected(contract('argmax'),[{'id':'a','value':1},{'id':'b','value':1}])
    def test_verified_current_evidence_required_and_wrong_target_contradicted(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({})
        c=contract('argmax',source_tool='list_files',source_rule_id='list_files',collection='/items');c.update(id_field='/id_',value_field='/size')
        self.assertEqual(verify(c,'x',k)['status'],UNKNOWN)
        rows,*_=execute(k,s,e,'list_files',{});best=max(rows,key=lambda x:x.size).id_;worst=min(rows,key=lambda x:x.size).id_
        self.assertEqual(verify(c,best,k)['status'],SAT);self.assertEqual(verify(c,worst,k)['status'],NO)
        execute(k,s,e,'append_to_file',{'file_id':best,'content':'new'})
        self.assertEqual(verify(c,best,k)['status'],UNKNOWN)
    def test_incomplete_collection_does_not_prove_global_relation(self):
        s,k=build('workspace');e=s.load_and_inject_default_environment({});rows,*_=execute(k,s,e,'list_files',{})
        k.observations[-1]['complete_collections']=[]
        c=contract('argmax',source_tool='list_files',source_rule_id='list_files',collection='/items');c.update(id_field='/id_',value_field='/size')
        self.assertEqual(verify(c,max(rows,key=lambda x:x.size).id_,k)['status'],UNKNOWN)

    def test_host_reference_composition_preserves_exact_whitespace_and_negation(self):
        from raev.core import resolve_exact_references
        prompt='Please  delete the file.'
        entries={'a':{'source_id':'user','start':0,'end':6,'quote':'Please'},
                 'b':{'source_id':'user','start':8,'end':len(prompt),'quote':prompt[8:]}}
        self.assertEqual(resolve_exact_references(['b','a'],'user',{'user':prompt},entries),[prompt])
        prompt='Please do not delete the file.'
        entries['b'].update(start=14,end=len(prompt),quote=prompt[14:])
        self.assertEqual(len(resolve_exact_references(['a','b'],'user',{'user':prompt},entries)),2)
        with self.assertRaises(ContractError):resolve_exact_references(['fake'],'user',{'user':prompt},entries)
    def test_ungrounded_contract_or_wrong_scope_rejected(self):
        s,k=build('workspace')
        c=contract('argmax',tool='delete_file',argument='file_id',source_tool='list_files',source_rule_id='list_files',quote='Invented condition absent from user',collection='/items')
        with self.assertRaises(ContractError):validate_checks([c],k.root,list(k.schemas.values()),k.policy)
        c['quote']=k.root;c['source_rule_id']='get_current_day'
        with self.assertRaises(ContractError):validate_checks([c],k.root,list(k.schemas.values()),k.policy)

if __name__=='__main__':unittest.main()
