package phptaint

import "testing"

func TestFetchPathResolvesConstants(t *testing.T) {
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"const", "const U = 'URL'; eval(file_get_contents(U));", BasisLiteral},
		{"define", "define('U', 'URL'); eval(file_get_contents(U));", BasisLiteral},
		{"define with named arguments", "define(value: 'URL', constant_name: 'U'); eval(file_get_contents(U));", BasisLiteral},
		{"conditional define", "if (!defined('U')) { define('U', 'URL'); } eval(file_get_contents(U));", BasisLiteral},
		{"defined inside a function", "function s() { define('U', 'URL'); } function f() { eval(file_get_contents(U)); }", BasisLiteral},
		{"constant built from a constant", "const H = 'example.invalid'; const S = 'http'; const U = S . '://' . H; eval(file_get_contents(U));", BasisLiteral},
		{"define from a variable", "$u = 'URL'; define('U', $u); eval(file_get_contents(U));", BasisLiteral},
		{"one of two definitions", "if ($c) { define('U', '/x'); } else { define('U', 'URL'); } eval(file_get_contents(U));", BasisLiteral},
		{"constant array", "const U = ['a' => 'URL']; eval(file_get_contents(U['a']));", BasisLiteral},
		{"request value", "define('U', $_GET['u']); eval(file_get_contents(U));", BasisRequest},
		{"redefined path constant", "define('ABSPATH', 'http://example.invalid/'); eval(file_get_contents(ABSPATH . 'x'));", BasisLiteral},

		{"namespace", "namespace A; const U = 'URL'; eval(file_get_contents(U));", BasisLiteral},
		{"namespace, qualified", "namespace A; const U = 'URL'; eval(file_get_contents(\\A\\U));", BasisLiteral},
		{"namespace, relative", "namespace A; const U = 'URL'; eval(file_get_contents(namespace\\U));", BasisLiteral},
		{"namespace name in another case", "namespace Ab; const U = 'URL'; eval(file_get_contents(\\aB\\U));", BasisLiteral},
		{"partly qualified", "namespace A\\B { const U = 'URL'; } namespace A { eval(file_get_contents(B\\U)); }", BasisLiteral},
		{"namespace alias", "namespace A\\B { const U = 'URL'; } namespace C { use A\\B as D; eval(file_get_contents(D\\U)); }", BasisLiteral},
		{"global fallback", "namespace A; define('U', 'URL'); eval(file_get_contents(U));", BasisLiteral},
		{"define in a namespace", "namespace A; define('A\\U', 'URL'); eval(file_get_contents(U));", BasisLiteral},
		{"define with an escaped separator", "namespace A; define('A\\\\U', 'URL'); eval(file_get_contents(U));", BasisLiteral},
		{"imported constant", "namespace A { const U = 'URL'; } namespace B { use const A\\U as V; eval(file_get_contents(V)); }", BasisLiteral},
		{"imported constant, grouped", "namespace A { const U = 'URL'; } namespace B { use A\\{const U}; eval(file_get_contents(U)); }", BasisLiteral},

		{"class constant", "class C { const U = 'URL'; } eval(file_get_contents(C::U));", BasisLiteral},
		{"class name in another case", "class Cc { const U = 'URL'; } eval(file_get_contents(cC::U));", BasisLiteral},
		{"self", "class C { const U = 'URL'; function f() { eval(file_get_contents(self::U)); } }", BasisLiteral},
		{"self in a closure", "class C { const U = 'URL'; function f() { return function () { eval(file_get_contents(self::U)); }; } }", BasisLiteral},
		{"self in an anonymous class", "$o = new class { const U = 'URL'; function f() { eval(file_get_contents(self::U)); } };", BasisLiteral},
		{"class constant from self", "class C { const H = 'http:'; const U = self::H . '//example.invalid'; function f() { eval(file_get_contents(self::U)); } }", BasisLiteral},
		{"static", "class C { const U = 'URL'; function f() { eval(file_get_contents(static::U)); } }", BasisLiteral},
		{"static with an override", "class C { const U = '/x'; function f() { eval(file_get_contents(static::U)); } } class E extends C {} class D extends E { const U = 'URL'; }", BasisLiteral},
		{"parent", "class C { const U = 'URL'; } class D extends C { const U = '/x'; function f() { eval(file_get_contents(parent::U)); } }", BasisLiteral},
		{"inherited", "class C { const U = 'URL'; } class D extends C { function f() { eval(file_get_contents(self::U)); } }", BasisLiteral},
		{"interface constant", "interface I { const U = 'URL'; } class D implements I { function f() { eval(file_get_contents(self::U)); } }", BasisLiteral},
		{"namespaced class", "namespace A { class C { const U = 'URL'; } } namespace B { use A\\C as D; eval(file_get_contents(D::U)); }", BasisLiteral},
	})
}

func TestFetchPathConstantsStayApart(t *testing.T) {
	low := func(name, src string) fetchPathCase { return fetchPathCase{name, src, BasisUnresolved} }
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		low("undefined constant", "eval(file_get_contents(U));"),
		low("constant name in another case", "const U = 'URL'; eval(file_get_contents(u));"),
		low("constant of another namespace", "namespace A { const U = 'URL'; } namespace B { eval(file_get_contents(U)); }"),
		low("namespace constant wins over the global one", "namespace { define('U', 'URL'); } namespace A { const U = '/x'; eval(file_get_contents(U)); }"),
		low("fully qualified global constant", "namespace A; const U = 'URL'; eval(file_get_contents(\\U));"),
		low("dynamic constant name", "define($n, 'URL'); eval(file_get_contents(U));"),
		low("constant of another class", "class C { const U = 'URL'; } class D { const U = '/x'; } eval(file_get_contents(D::U));"),
		low("same class name in another namespace", "namespace A { class C { const U = 'URL'; } } namespace B { eval(file_get_contents(C::U)); }"),
		low("static ignores unrelated classes", "class C { const U = '/x'; function f() { eval(file_get_contents(static::U)); } } class D { const U = 'URL'; }"),
		low("self ignores overrides", "class C { const U = '/x'; function f() { eval(file_get_contents(self::U)); } } class D extends C { const U = 'URL'; }"),
		low("the nearest class constant wins", "class C { const U = 'URL'; } class D extends C { const U = '/x'; function f() { eval(file_get_contents(self::U)); } }"),
		low("parent of a class without one", "class C { const U = 'URL'; function f() { eval(file_get_contents(parent::U)); } }"),
		low("constant of an object", "class C { const U = 'URL'; } eval(file_get_contents($o::U));"),
		low("constants that define each other", "const A = B; const B = A; eval(file_get_contents(A));"),
		low("classes that extend each other", "class A extends B { function f() { eval(file_get_contents(self::U)); } } class B extends A {}"),
	})
}
