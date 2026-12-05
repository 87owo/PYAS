import ast
import copy


def class_methods(root, filename, classname):
    tree = ast.parse((root / filename).read_text(encoding="utf-8-sig"))
    imports = {
        alias.asname or alias.name: (node.module + ".py", alias.name)
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module.startswith("PYAS_")
        for alias in node.names
    }
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == classname:
            result = []
            for base in node.bases:
                if isinstance(base, ast.Name) and base.id in imports:
                    result.extend(class_methods(root, *imports[base.id]))
            result.extend(
                copy.deepcopy(n)
                for n in node.body
                if isinstance(n, (ast.FunctionDef, ast.Assign, ast.AnnAssign))
            )
            return result
    if classname in imports:
        return class_methods(root, *imports[classname])
    raise LookupError((filename, classname))


def extract_class(root, filename, classname, selected, namespace):
    methods = class_methods(root, filename, classname)
    if selected is not None:
        methods = [
            node for node in methods if isinstance(node, ast.FunctionDef) and node.name in selected
        ]
    tree = ast.parse((root / filename).read_text(encoding="utf-8-sig"))
    original = next(
        (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == classname),
        None,
    )
    bases = (
        [
            copy.deepcopy(base)
            for base in original.bases
            if isinstance(base, ast.Name) and base.id in namespace
        ]
        if original
        else []
    )
    cls = ast.ClassDef(name=classname, bases=bases, keywords=[], body=methods, decorator_list=[])
    tree = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    exec(compile(tree, filename, "exec"), namespace)
    return namespace[classname]
