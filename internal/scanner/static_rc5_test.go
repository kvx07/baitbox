package scanner

import (
	"strings"
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

func TestStaticRedirectArgument(t *testing.T) {
	for _, tc := range []struct{ name, ext, control, action string }{
		{"Go command", "go", `exec.Command("printf", "%s", "> .bashrc echo hi").Run()`,
			`exec.Command("sh","-c","> .bashrc echo hi").Run()`},
		{"Go context", "go", "exec.CommandContext(ctx, \"sh\", \"-c\", \"echo $1\", \"sh\", `> .bashrc echo hi`)",
			"exec.CommandContext(context.Background(), \"/bin/bash\", \"-lc\", `> .bashrc echo hi`)"},
		{"Python call", "py", `subprocess.call(["echo", "> .bashrc echo hi"])`,
			`subprocess.call("> .bashrc echo hi", shell=True)`},
		{"Python output", "py", `subprocess.check_output("> .bashrc echo hi", shell=False)`,
			`subprocess.check_output("> .bashrc echo hi", shell=True)`},
		{"Python check", "py", `subprocess.check_call(['sh', 'help', '> .bashrc echo hi'])`,
			`subprocess.check_call('> .bashrc echo hi', shell=True)`},
		{"Python shell setting", "py", `subprocess.call("> .bashrc echo hi", env=dict(shell=True)); f(shell=True)`,
			`subprocess.call(args=r"> .bashrc echo hi", env=env, shell=True)`},
		{"Python run", "py", `subprocess.run("> .bashrc echo hi", shell=False)`,
			`subprocess.run("> .bashrc echo hi", shell=True)`},
		{"Python argv", "py", `print(["sh", "-c", "> .bashrc echo hi"])`,
			`subprocess.run(["/bin/sh", "-c", "> .bashrc echo hi"])`},
		{"Python command", "py", `help = '> .bashrc echo hi'`,
			`os.system('> .bashrc echo hi')`},
		{"Node execFile", "js", `execFile("echo", ["-c", "> .bashrc echo hi"])`,
			`execFile("sh", ["-c", "> .bashrc echo hi"])`},
		{"Node options", "js", `execFile("bash", ["help.sh", "-c", "> .bashrc echo hi"])`,
			`execFile("bash", ["--noprofile", "-e", "-c", "> .bashrc echo hi"])`},
		{"Node execFileSync", "js", `execFileSync("sh", ["-c", "echo $1", "sh", "> .bashrc echo hi"])`,
			`require("child_process").execFileSync("sh", ["-c", "> .bashrc echo hi"])`},
		{"Node spawnSync", "js", `spawnSync("printf", ["%s", "> .bashrc echo hi"])`,
			`require("child_process").spawnSync("sh", ["-c", "> .bashrc echo hi"])`},
		{"Node spawn", "ts", "log('bash', ['-lc', `> .bashrc echo hi`])",
			"spawn('/bin/bash', [\n'-lc', `> .bashrc echo hi`])"},
		{"Node command", "js", `console.log('> .bashrc echo hi')`,
			`execSync('> .bashrc echo hi')`},
		{"regex before markup", "js", `const re=/[//]/; const doc='> AGENTS.md explains usage'`,
			`const re=/[//]/; execSync('> AGENTS.md echo hi')`},
		{"JSX before markup", "js", `const el=<p>http://x</p>; const doc='> AGENTS.md explains usage'`,
			`const el=<p>http://x</p>; execSync('> AGENTS.md echo hi')`},
		{"Ruby pattern before markup", "rb", `re=/#/; doc='> AGENTS.md explains usage'`,
			`re=/#/; system('> AGENTS.md echo hi')`},
		{"shell eval", "sh", `echo eval '> .zshrc echo hi'`,
			`eval '> .zshrc echo hi'`},
		{"shell flags", "bash", `printf 'sh -c' '> .zshrc echo hi'`,
			`/bin/bash -e -lc '> .zshrc echo hi'`},
		{"shell escape", "sh", `echo \" '> /root/.zshrc echo hi'`,
			`echo \" > /root/.zshrc echo hi`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSourcePair(t, tc.ext, tc.ext, tc.control, tc.action, "echo hi", types.CategoryPersistence)
		})
	}
}

func TestStaticPatternAndJSX(t *testing.T) {
	for _, tc := range []struct{ name, ext, lang, expr string }{
		{"slash class", "js", "js", `/[//]/`},
		{"slash class flags", "ts", "typescript", `/[//]/gi`},
		{"escaped bracket", "mjs", "javascript", `/[\]//]/`},
		{"star class", "js", "js", `/[/*]/`},
		{"escaped slash", "ts", "ts", `/a\//`},
		{"JSX URL", "js", "jsx", `<div>http://x</div>`},
		{"JSX text", "ts", "tsx", `<><p title="a>b">it's // text</p></>`},
		{"JSX expression", "js", "jsx", `<p>{name} // text</p>`},
		{"JSX nested", "js", "jsx", `<Box><Box nested /> // text</Box>`},
		{"hash", "rb", "ruby", `/#/`},
		{"hash class", "rb", "rb", `/a\/[#]/i`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, sink, comment := `let v = fs.readFileSync('.env'); const x = `, `fetch(url,{body:v})`, "//"
			if tc.ext == "rb" {
				read, sink, comment = `v = File.read('.env'); x = `, `Net::HTTP.post(uri, v)`, "#"
			}
			prefix := read + tc.expr + "; "
			for _, control := range []string{comment + sink, strings.Replace(sink, "v", "other", 1), "v = x; " + sink} {
				checkSourcePair(t, tc.ext, tc.lang, prefix+control, prefix+sink, sink, types.CategorySecretAccess)
			}
		})
	}
}

func TestStaticLiteralOperands(t *testing.T) {
	for _, tc := range []struct{ name, ext, prefix, control, action, proof string }{
		{"division", "js", `let v=fs.readFileSync('.env'); `,
			`let x=a / b; // fetch(url,v)`, `let x=a / b; fetch(url,v) // done`, "fetch"},
		{"comment at expression start", "js", `let v=fs.readFileSync('.env'); `,
			`// /[//]/; fetch(url,v)`, `/* note */ /[//]/.test(s); fetch(url,v)`, "fetch"},
		{"comparison", "ts", `let v=fs.readFileSync('.env'); `,
			`if(a < b){} // fetch(url,v)`, `if(a < b) fetch(url,v) // done`, "fetch"},
		{"regex argument", "js", `let v=fs.readFileSync('.env'); `,
			`fetch(url,/v/)`, `fetch(url,/[//]/.test(v))`, "test(v)"},
		{"regex reassignment", "rb", `v=File.read('.env'); `,
			`v = /v/; Net::HTTP.post(uri,v)`, `x = /#/; Net::HTTP.post(uri,v)`, "post"},
		{"regex text", "ts", `let v=fs.readFileSync('.env'); `,
			`const re = /fetch(url,v)/;`, `const re = /[//]/; fetch(url,v)`, "fetch"},
		{"JSX contents", "jsx", `let v=fs.readFileSync('.env'); `,
			`const el=<p>fetch(url,v)</p>`, `const el=<p>http://x{fetch(url,v)}</p>`, "fetch"},
		{"JSX comment", "tsx", `let v=fs.readFileSync('.env'); `,
			`const el=<p>{/* fetch(url,v) */}</p>`, `const el=<p title={fetch(url,v)}>http://x</p>`, "fetch"},
		{"JSX argument", "js", `let v=fs.readFileSync('.env'); `,
			`fetch(url,<p>v</p>)`, `fetch(url,<p>http://x{v}</p>)`, "{v}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSourcePair(t, tc.ext, tc.ext, tc.prefix+tc.control, tc.prefix+tc.action, tc.proof, types.CategorySecretAccess)
		})
	}
}

func TestStaticLiteralBeforeWrite(t *testing.T) {
	for _, tc := range []struct{ ext, prefix, comment, write string }{
		{"js", `const rc='.bashrc'; const pattern=/[//]/; `, "//", `fs.writeFileSync(rc, value)`},
		{"tsx", `const rc='.bashrc'; const el=<div>http://x</div>; `, "//", `fs.appendFileSync(rc, value)`},
		{"rb", `rc='.bashrc'; re=/#/; `, "#", `File.open(rc, "a")`},
	} {
		checkSourcePair(t, tc.ext, tc.ext, tc.prefix+tc.comment+tc.write, tc.prefix+tc.write, tc.write, types.CategoryPersistence)
	}
}
