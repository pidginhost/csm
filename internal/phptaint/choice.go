package phptaint

import "github.com/VKCOM/php-parser/pkg/ast"

// choice records an expression whose result is only a decision: a test, or an
// operator that yields a bool or an int. What it reads can pick between values
// written in the file but gives them no text. Assignments inside still count.
func (v *factVisitor) choice(n ast.Vertex) {
	if n != nil && v.f.count() && !v.excluded(n) {
		v.f.choices = append(v.f.choices, n)
	}
}

func (v *factVisitor) ExprTernary(n *ast.ExprTernary) {
	// $a ?: $b returns the condition itself.
	if n.IfTrue != nil {
		v.choice(n.Cond)
	}
}

func (v *factVisitor) ExprMatch(n *ast.ExprMatch) {
	v.choice(n.Expr)
	for _, node := range n.Arms {
		if arm, ok := node.(*ast.MatchArm); ok {
			for _, test := range arm.Exprs {
				v.choice(test)
			}
		}
	}
}

func (v *factVisitor) ExprBooleanNot(n *ast.ExprBooleanNot)                     { v.choice(n) }
func (v *factVisitor) ExprIsset(n *ast.ExprIsset)                               { v.choice(n) }
func (v *factVisitor) ExprEmpty(n *ast.ExprEmpty)                               { v.choice(n) }
func (v *factVisitor) ExprInstanceOf(n *ast.ExprInstanceOf)                     { v.choice(n) }
func (v *factVisitor) ExprBinaryBooleanAnd(n *ast.ExprBinaryBooleanAnd)         { v.choice(n) }
func (v *factVisitor) ExprBinaryBooleanOr(n *ast.ExprBinaryBooleanOr)           { v.choice(n) }
func (v *factVisitor) ExprBinaryLogicalAnd(n *ast.ExprBinaryLogicalAnd)         { v.choice(n) }
func (v *factVisitor) ExprBinaryLogicalOr(n *ast.ExprBinaryLogicalOr)           { v.choice(n) }
func (v *factVisitor) ExprBinaryLogicalXor(n *ast.ExprBinaryLogicalXor)         { v.choice(n) }
func (v *factVisitor) ExprBinaryEqual(n *ast.ExprBinaryEqual)                   { v.choice(n) }
func (v *factVisitor) ExprBinaryNotEqual(n *ast.ExprBinaryNotEqual)             { v.choice(n) }
func (v *factVisitor) ExprBinaryIdentical(n *ast.ExprBinaryIdentical)           { v.choice(n) }
func (v *factVisitor) ExprBinaryNotIdentical(n *ast.ExprBinaryNotIdentical)     { v.choice(n) }
func (v *factVisitor) ExprBinaryGreater(n *ast.ExprBinaryGreater)               { v.choice(n) }
func (v *factVisitor) ExprBinaryGreaterOrEqual(n *ast.ExprBinaryGreaterOrEqual) { v.choice(n) }
func (v *factVisitor) ExprBinarySmaller(n *ast.ExprBinarySmaller)               { v.choice(n) }
func (v *factVisitor) ExprBinarySmallerOrEqual(n *ast.ExprBinarySmallerOrEqual) { v.choice(n) }
func (v *factVisitor) ExprBinarySpaceship(n *ast.ExprBinarySpaceship)           { v.choice(n) }
