package selftest

import (
	"os/exec"
	"regexp"
	"testing"
)

func TestCharacterCodeBuildersMakeCallableFunctions(t *testing.T) {
	// Evaluate only the literal name construction, never the payload or its
	// invocation. PHP language constructs cannot be variable functions.
	builders := map[string]*regexp.Regexp{
		"obfuscated_chr_builder":   regexp.MustCompile(`^<\?php\s+(\$(s)=chr\([0-9]+\)(?:\.chr\([0-9]+\))*;)`),
		"obfuscated_digit_builder": regexp.MustCompile(`^<\?php\s+(\$d='[0-9]+'; \$(f)=''; for\(\$i=0;\$i<strlen\(\$d\);\$i\+=3\)\{\$f\.=chr\(\(int\)substr\(\$d,\$i,3\)\);\})`),
	}
	for _, sample := range Samples() {
		builder := builders[sample.Name]
		if builder == nil {
			continue
		}
		delete(builders, sample.Name)
		content, err := sample.Content()
		if err != nil {
			t.Fatal(err)
		}
		assignment := builder.FindSubmatch(content)
		if len(assignment) != 3 {
			t.Fatalf("%s has no literal function-name construction", sample.Name)
		}
		name := "$" + string(assignment[2])
		probe := string(assignment[1]) + `if (!is_callable(` + name + `)) { fwrite(STDERR, "not callable: " . ` + name + `); exit(1); }`
		if output, err := exec.Command("php", "-r", probe).CombinedOutput(); err != nil {
			t.Fatalf("%s does not construct a callable function: %v: %s", sample.Name, err, output)
		}
	}
	if len(builders) != 0 {
		t.Fatalf("samples missing from the bundle: %v", builders)
	}
}
