"""AST analysis via graphql-core (proper parser, not regex)."""
from graphql import FieldNode, FragmentDefinitionNode, OperationDefinitionNode, parse


def _fragments(doc): return {d.name.value:d for d in doc.definitions if isinstance(d,FragmentDefinitionNode)}
def _walk(sel_set,frags,depth,seen,stats,list_fields=()):
    if not sel_set: return
    for sel in sel_set.selections:
        if isinstance(sel,FieldNode):
            stats["fields"]+=1
            if sel.alias: stats["aliases"]+=1
            stats["directives"]+=len(sel.directives or [])
            stats["max_depth"]=max(stats["max_depth"],depth)
            mult=1
            for a in sel.arguments or []:
                if a.name.value in ("first","limit","count","pageSize"):
                    try: mult=max(mult,min(int(a.value.value),1000))
                    except Exception: pass
            stats["cost"]+=mult*(1+ (stats.get("_list_mult",1)-1))
            if sel.selection_set:
                old=stats.get("_list_mult",1); stats["_list_mult"]=old* (mult if sel.name.value in list_fields else 1)
                _walk(sel.selection_set,frags,depth+1,seen,stats,list_fields); stats["_list_mult"]=old
        elif sel.kind=="fragment_spread":
            name=sel.name.value
            if name in frags and name not in seen:
                _walk(frags[name].selection_set,frags,depth,seen|{name},stats,list_fields)
        elif sel.kind=="inline_fragment":
            _walk(sel.selection_set,frags,depth,seen,stats,list_fields)
def analyze_operation(query, list_fields=()):
    doc=parse(query); frags=_fragments(doc)
    ops=[d for d in doc.definitions if isinstance(d,OperationDefinitionNode)]
    stats={"fields":0,"aliases":0,"directives":0,"max_depth":0,"cost":0,"operations":len(ops),
           "operation_types":[o.operation.value for o in ops],"fragments":len(frags)}
    for o in ops: _walk(o.selection_set,frags,1,set(),stats,set(list_fields))
    stats.pop("_list_mult",None)
    stats["cost_note"]="heuristic estimate, not measured backend cost"
    return stats
def operation_type(query):
    doc=parse(query)
    for d in doc.definitions:
        if isinstance(d,OperationDefinitionNode): return d.operation.value
    return "unknown"
def field_names(query):
    doc=parse(query); names=[]
    def rec(s):
        if not s: return
        for sel in s.selections:
            if isinstance(sel,FieldNode): names.append(sel.name.value); rec(sel.selection_set)
            elif getattr(sel,"selection_set",None): rec(sel.selection_set)
    for d in doc.definitions:
        if isinstance(d,(OperationDefinitionNode,FragmentDefinitionNode)): rec(d.selection_set)
    return names
