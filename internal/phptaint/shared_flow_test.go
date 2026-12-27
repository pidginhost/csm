package phptaint

import (
	"context"
	"fmt"
	"testing"
)

func TestSharedPathProofs(t *testing.T) {
	for name, tc := range map[string]struct {
		src   string
		basis Basis
	}{
		"argument":               {`function run($x){eval($x);} function load($url){run(file_get_contents($url));} load('https://example.com/a');`, BasisCallArgument},
		"property":               {`class A { function load($url){$this->x = file_get_contents($url);} function run(){include $this->x;} } (new A)->load('https://example.com/a');`, BasisCallArgument},
		"later spread":           {`function load($a,$b,$x){eval($x);} load('local', ...$a, ...[curl_exec($c)]);`, BasisAlwaysRemote},
		"variadic spread":        {`function load($a,...$x){eval($x[1]);} load('local', 1, ...[curl_exec($c)]);`, BasisAlwaysRemote},
		"lines":                  {`function load($url){$_SESSION['x'] = file($url);} function run(){eval($_SESSION['x'][0]);} load('https://example.com/a');`, BasisCallArgument},
		"wrapper":                {`function get($url){return file_get_contents($url);} function load($url){global $x; $x=get($url);} load('https://example.com/a'); eval($x);`, BasisCallArgument},
		"nested through child":   {`class A {function store(){ $this->api->file = curl_exec($c); }} class B extends A {function run(){eval($this->api->file);}}`, BasisAlwaysRemote},
		"through nested object":  {`class A {function run(){eval($this->x);}} class B { function load(){ $this->a=new A; $this->a->x=curl_exec($c); } }`, BasisAlwaysRemote},
		"through global object":  {`class A {function run(){eval($this->x);}} $a=new A; $GLOBALS['a']->x=curl_exec($c);`, BasisAlwaysRemote},
		"through session object": {`class A {function run(){eval($this->x);}} $_SESSION['a']=new A; $_SESSION['a']->x=curl_exec($c);`, BasisAlwaysRemote},
		"foreign property":       {`class A {function run(){eval($this->x);}} $a=new A; $a->$name=curl_exec($c);`, BasisAlwaysRemote},
		"multiple constructors":  {`class A {static function make(){return new static(curl_exec($c));} function __construct($x){eval($x);}} class B extends A {function __construct($x){echo $x;}} class C extends A {function __construct($x){echo $x;}} A::make();`, BasisAlwaysRemote},
		"implicit getter":        {`class A implements IteratorAggregate { function load(){ $this->x=curl_exec($c); } function getIterator(): Traversable {yield $this->x;} } foreach(new A as $x) eval($x);`, BasisAlwaysRemote},
		"late constructor":       {`class A {static function make(){return new static(curl_exec($c));}} class B extends A {function __construct($x){eval($x);}} B::make();`, BasisAlwaysRemote},
		"trait constructor":      {`trait T {static function make(){return new self(curl_exec($c));}} class B {use T; function __construct($x){eval($x);}} B::make();`, BasisAlwaysRemote},
		"qualified getter":       {`namespace A { function readX(){return $_SESSION['x'];} } namespace B { $_SESSION['x']=curl_exec($c); eval(\A\readX()); }`, BasisAlwaysRemote},
		"buffer request":         {`ob_start(); readfile($_GET['url']); eval(ob_get_clean());`, BasisRequest},
		"buffer variable":        {`$u='https://example.com/a'; ob_start(); readfile($u); eval(ob_get_clean());`, BasisLiteral},
		"buffer argument":        {`function load($u){ob_start(); readfile($u); return ob_get_clean();} eval(load('https://example.com/a'));`, BasisCallArgument},
	} {
		t.Run(name, func(t *testing.T) {
			report := Analyze(context.Background(), []byte("<?php "+tc.src))
			if report.Status != StatusAnalyzed || len(report.Results) != 1 || report.Results[0].Basis != tc.basis || report.Results[0].Confidence != ConfidenceHigh {
				t.Errorf("got %+v, want one High %v flow", report, tc.basis)
			}
		})
	}
}

const sharedChildren = `class B extends A {} class C extends A {} class D extends A {} class E extends A {} class F extends A {} class G extends A {} class H extends A {} class I extends A {} `

func TestSharedDistinctStorage(t *testing.T) {
	for name, src := range map[string]string{
		"another getter":              `class A { function load(){ $this->file=curl_exec($c); } function get(){return $this->file;} } $view = new View; include $view->get();`,
		"another namespace":           `namespace A { function get(){return $_SESSION['file'];} } namespace B { $_SESSION['file']=curl_exec($c); function get(){return 'view.php';} include get(); }`,
		"same prefix on siblings":     `class A { function check(){ return $this->api; } } class B extends A { function load(){ $this->api->file=curl_exec($c); }} class C extends A { function render(){include $this->api->file;} }`,
		"another constructor":         `class A { static function make(){return new static('local');} } class B extends A {function __construct($x){echo $x;}} class C extends A {function __construct($x){include $x;}} new B(curl_exec($c));`,
		"argument before spread":      `function render($file,...$args){ include $file; } $args=[curl_exec($c)]; render('view.php',...$args);`,
		"named argument after spread": `function render($file,$data){ include $file; } render(...['view.php'],data:curl_exec($c));`,
		"empty and NUL keys":          `$_SESSION["\x00"]=curl_exec($c); include $_SESSION[''];`,
		"sibling in big family":       `class A {} ` + sharedChildren + `class Request extends A {function get(){ $this->file=curl_exec($c); }} class View extends A {function render(){ include $this->file; }}`,
		"empty key":                   `$_SESSION['data']=curl_exec($c); include $_SESSION[''];`,
		"superglobal properties":      `$GLOBALS['api']->file = curl_exec($c); include $_SESSION['tpl']->file;`,
		"across methods":              `function load(){ $GLOBALS['api']->file = curl_exec($c); } function render(){ include $_SESSION['tpl']->file; }`,
		"property paths":              `class A {function load(){ $this->api->file = curl_exec($c); } function render(){ include $this->tpl->file; }}`,
		"big family":                  `class A {} ` + sharedChildren + `class Request {function get(){ $this->file=curl_exec($c); }} class View {function render(){ include $this->file; }}`,
		"buffer count":                `$u='https://example.com/a'; $n=readfile($u); $body=ob_get_clean(); include 'v'.$n;`,
		"local caller":                `function load($url){return file_get_contents($url);} function run($x){include $x;} load('https://example.com/a'); run(load('/local'));`,
		"buffer local caller":         `function load($url){ob_start(); readfile($url); return ob_get_clean();} function run($x){include $x;} load('https://example.com/a'); run(load('/local'));`,
	} {
		t.Run(name, func(t *testing.T) {
			report := Analyze(context.Background(), []byte("<?php "+src))
			if report.Status != StatusAnalyzed || len(report.Results) != 0 {
				t.Errorf("got %+v, want no flows", report)
			}
		})
	}
}

func TestSharedWideParent(t *testing.T) {
	const family = `class A {function load($n){ $this->%s=curl_exec($c); }} ` + sharedChildren
	for _, prop := range []string{"file", "$n"} {
		for extends, want := range map[string]int{"extends A": 1, "": 0} {
			src := fmt.Sprintf("<?php "+family+`class View %s {function render(){include $this->file;}}`, prop, extends)
			r := Analyze(context.Background(), []byte(src))
			if r.Status != StatusAnalyzed || len(r.Results) != want {
				t.Errorf("%s %s got %+v", prop, extends, r)
			}
		}
	}
}
