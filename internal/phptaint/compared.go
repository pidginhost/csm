package phptaint

import (
	"bytes"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// runsUnseenCode reports whether src names something PHP calls on its own: an
// object turning into text, or an error, tick or signal handler. Each can
// change a variable between a comparison and the read it guards.
func runsUnseenCode(src []byte) bool {
	src = bytes.ToLower(src)
	for _, name := range []string{"__tostring", "set_error_handler", "register_tick_function", "pcntl_signal"} {
		if bytes.Contains(src, []byte(name)) {
			return true
		}
	}
	return false
}

// StmtIf marks reads whose value the condition just fixed:
//
//	if ($type == 'date' || $type == 'base64') { $code .= "f('$type');"; }
//
// $type is one of those strings there, wherever it came from. The branch may
// hold only one assignment built from strings and variables: its right side is
// read before anything in the branch could change the variable.
func (v *factVisitor) StmtIf(n *ast.StmtIf) {
	if !v.f.count() {
		return
	}
	value := soleAssignedText(n.Stmt)
	if value == nil {
		return
	}
	name, ok := comparedVariable(n.Cond)
	if !ok {
		return
	}
	var reads []*ast.ExprVariable
	todo := []ast.Vertex{value}
	for len(todo) > 0 {
		node := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		switch e := node.(type) {
		case *ast.ScalarString, *ast.ScalarLnumber, *ast.ScalarEncapsedStringPart:
		case *ast.ScalarEncapsed:
			todo = append(todo, e.Parts...)
		case *ast.ScalarEncapsedStringBrackets:
			todo = append(todo, e.Var)
		case *ast.ExprBrackets:
			todo = append(todo, e.Expr)
		case *ast.ExprBinaryConcat:
			todo = append(todo, e.Left, e.Right)
		case *ast.ExprVariable:
			switch varName(e.Name) {
			case "":
				return
			case name:
				reads = append(reads, e)
			}
		default:
			return
		}
	}
	for _, read := range reads {
		if v.f.compared == nil {
			v.f.compared = map[*ast.ExprVariable]bool{}
		}
		v.f.compared[read] = true
	}
}

// soleAssignedText returns the right side of a branch that is one assignment
// to a plain variable, or nil.
func soleAssignedText(branch ast.Vertex) ast.Vertex {
	if list, ok := branch.(*ast.StmtStmtList); ok {
		if len(list.Stmts) != 1 {
			return nil
		}
		branch = list.Stmts[0]
	}
	stmt, ok := branch.(*ast.StmtExpression)
	if !ok {
		return nil
	}
	var target, value ast.Vertex
	switch a := stmt.Expr.(type) {
	case *ast.ExprAssign:
		target, value = a.Var, a.Expr
	case *ast.ExprAssignConcat:
		target, value = a.Var, a.Expr
	}
	if _, ok := target.(*ast.ExprVariable); !ok {
		return nil
	}
	return value
}

// comparedVariable names the one variable that every way of passing cond
// compares equal to a quoted string. A number, a constant or true proves
// nothing: older PHP finds 0 == 'any text' true.
func comparedVariable(cond ast.Vertex) (string, bool) {
	name := ""
	todo := []ast.Vertex{cond}
	for len(todo) > 0 {
		node := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		var left, right ast.Vertex
		switch e := node.(type) {
		case *ast.ExprBrackets:
			todo = append(todo, e.Expr)
			continue
		case *ast.ExprBinaryBooleanOr:
			todo = append(todo, e.Left, e.Right)
			continue
		case *ast.ExprBinaryLogicalOr:
			todo = append(todo, e.Left, e.Right)
			continue
		case *ast.ExprBinaryEqual:
			left, right = e.Left, e.Right
		case *ast.ExprBinaryIdentical:
			left, right = e.Left, e.Right
		default:
			return "", false
		}
		if _, quoted := left.(*ast.ScalarString); quoted {
			left, right = right, left
		}
		variable, ok := left.(*ast.ExprVariable)
		if _, quoted := right.(*ast.ScalarString); !ok || !quoted {
			return "", false
		}
		read := varName(variable.Name)
		if read == "" || (name != "" && read != name) {
			return "", false
		}
		name = read
	}
	return name, name != ""
}
