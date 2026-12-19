package runtime

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Bistutu/keel/internal/model"
)

var nonSlugRe = regexp.MustCompile(`[^a-z0-9_-]+`)

// ConvertDockerRun parses a `docker run ...` command string using pure Go stdlib
// and emits a clean, readable Docker Compose v2 YAML specification, extracted
// environment variables, and safety warnings for privileged/risky options.
func ConvertDockerRun(command string) (model.ComposeConvertResult, error) {
	raw := strings.TrimSpace(command)
	if raw == "" {
		return model.ComposeConvertResult{}, errors.New("docker run command cannot be empty")
	}
	if strings.ContainsRune(raw, 0) {
		return model.ComposeConvertResult{}, errors.New("command contains NUL byte")
	}
	// Collapse POSIX backslash-newline continuations.
	raw = strings.ReplaceAll(raw, "\\\r\n", " ")
	raw = strings.ReplaceAll(raw, "\\\n", " ")

	tokens, err := splitShellWords(raw)
	if err != nil {
		return model.ComposeConvertResult{}, err
	}
	if len(tokens) == 0 {
		return model.ComposeConvertResult{}, errors.New("empty command")
	}

	idx := 0
	if tokens[idx] == "sudo" {
		idx++
	}
	if idx >= len(tokens) || (tokens[idx] != "docker" && tokens[idx] != "podman") {
		return model.ComposeConvertResult{}, errors.New("command must start with 'docker run' (or 'podman run')")
	}
	idx++
	if idx < len(tokens) && tokens[idx] == "container" {
		idx++
	}
	if idx >= len(tokens) || tokens[idx] != "run" {
		return model.ComposeConvertResult{}, errors.New("command must be a 'docker run' invocation")
	}
	idx++

	var (
		name       string
		restart    string
		network    string
		workdir    string
		user       string
		memory     string
		cpus       string
		entrypoint string
		hostname   string
		platform   string
		privileged bool
		ports      []string
		volumes    []string
		labels     []string
		envFiles   []string
		capAdd     []string
		capDrop    []string
		env        = make(map[string]string)
		warnings   []string
		image      string
		cmdArgs    []string
	)

	takeVal := func(flag string, inline string, hasInline bool) (string, error) {
		if hasInline {
			return inline, nil
		}
		idx++
		if idx >= len(tokens) {
			return "", fmt.Errorf("flag %s requires a value", flag)
		}
		return tokens[idx], nil
	}

	for idx < len(tokens) {
		tok := tokens[idx]
		if tok == "--" {
			idx++
			if idx < len(tokens) {
				image = tokens[idx]
				cmdArgs = append(cmdArgs, tokens[idx+1:]...)
			}
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			image = tok
			cmdArgs = append(cmdArgs, tokens[idx+1:]...)
			break
		}

		// Expand combined short boolean flags like -dit, -dp? Stop on value flags.
		if !strings.HasPrefix(tok, "--") && len(tok) > 2 && !strings.ContainsRune(tok, '=') {
			allBool := true
			for _, r := range tok[1:] {
				if r != 'd' && r != 'i' && r != 't' {
					allBool = false
					break
				}
			}
			if allBool {
				idx++
				continue
			}
		}

		flag, inlineVal, hasInline := strings.Cut(tok, "=")
		switch flag {
		case "-d", "--detach", "-i", "--interactive", "-t", "--tty", "--rm", "--init":
			// Ignored or implied in Compose.
		case "--privileged":
			privileged = true
			warnings = append(warnings, "检测到 --privileged：容器拥有宿主机几乎全部权限，请确认是否确实必要")
		case "--name":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			name = v
		case "-p", "--publish":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			ports = append(ports, v)
			if strings.Count(v, ":") == 1 {
				warnings = append(warnings, fmt.Sprintf("端口映射 %s 默认监听所有网卡 (0.0.0.0)，建议改为 127.0.0.1:%s 并经反代暴露", v, v))
			}
		case "-v", "--volume":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			volumes = append(volumes, v)
			if strings.Contains(v, "/var/run/docker.sock") {
				warnings = append(warnings, "检测到挂载 /var/run/docker.sock，等效于宿主机 root 权限")
			}
		case "--mount":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			warnings = append(warnings, fmt.Sprintf("--mount 参数 %q 需在 Compose 中手动核对 long syntax", v))
		case "-e", "--env":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			if k, ev, ok := strings.Cut(v, "="); ok {
				if !isSafeEnvKey(k) {
					warnings = append(warnings, fmt.Sprintf("跳过不规范的环境变量名 %q", k))
				} else {
					env[k] = cleanSingleLine(ev)
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("环境变量 %q 未指定值，请在 .env 中手动补充", v))
				if isSafeEnvKey(v) {
					env[v] = ""
				}
			}
		case "--env-file":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			envFiles = append(envFiles, v)
		case "--restart":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			restart = v
		case "--network", "--net":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			network = v
		case "-w", "--workdir":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			workdir = v
		case "-u", "--user":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			user = v
		case "-m", "--memory":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			memory = v
		case "--cpus":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			cpus = v
		case "--entrypoint":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			entrypoint = v
		case "-l", "--label":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			labels = append(labels, v)
		case "-h", "--hostname":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			hostname = v
		case "--platform":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			platform = v
		case "--cap-add":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			capAdd = append(capAdd, v)
		case "--cap-drop":
			v, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			capDrop = append(capDrop, v)
		case "--pull":
			_, err := takeVal(flag, inlineVal, hasInline)
			if err != nil {
				return model.ComposeConvertResult{}, err
			}
			warnings = append(warnings, "--pull 策略未自动转换，请按需配置 pull_policy")
		default:
			if hasInline {
				warnings = append(warnings, fmt.Sprintf("未自动转换参数 %s", flag))
			} else {
				warnings = append(warnings, fmt.Sprintf("未自动转换参数 %s（如带值请手动补充）", flag))
			}
		}
		idx++
	}

	if image == "" {
		return model.ComposeConvertResult{}, errors.New("could not identify container image in docker run command")
	}

	stackName := sanitizeStackSlug(name)
	if stackName == "" {
		base := image
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if i := strings.Index(base, ":"); i >= 0 {
			base = base[:i]
		}
		if i := strings.Index(base, "@"); i >= 0 {
			base = base[:i]
		}
		stackName = sanitizeStackSlug(base)
	}
	if stackName == "" {
		stackName = "imported-app"
	}

	svcName := stackName
	if restart == "" {
		restart = "unless-stopped"
	}

	var sb strings.Builder
	sb.WriteString("services:\n")
	fmt.Fprintf(&sb, "  %s:\n", svcName)
	fmt.Fprintf(&sb, "    image: %s\n", yamlSafe(cleanSingleLine(image)))
	if name != "" {
		fmt.Fprintf(&sb, "    container_name: %s\n", yamlSafe(cleanSingleLine(name)))
	}
	if platform != "" {
		fmt.Fprintf(&sb, "    platform: %s\n", yamlSafe(cleanSingleLine(platform)))
	}
	if hostname != "" {
		fmt.Fprintf(&sb, "    hostname: %s\n", yamlSafe(cleanSingleLine(hostname)))
	}
	if user != "" {
		fmt.Fprintf(&sb, "    user: %s\n", yamlSafe(cleanSingleLine(user)))
	}
	if workdir != "" {
		fmt.Fprintf(&sb, "    working_dir: %s\n", yamlSafe(cleanSingleLine(workdir)))
	}
	if entrypoint != "" {
		fmt.Fprintf(&sb, "    entrypoint: %s\n", yamlSafe(cleanSingleLine(entrypoint)))
	}
	if privileged {
		sb.WriteString("    privileged: true\n")
	}
	fmt.Fprintf(&sb, "    restart: %s\n", yamlSafe(cleanSingleLine(restart)))

	if len(ports) > 0 {
		sb.WriteString("    ports:\n")
		for _, p := range ports {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(p)))
		}
	}

	if len(env) > 0 || len(envFiles) > 0 {
		sb.WriteString("    env_file:\n")
		if len(env) > 0 {
			sb.WriteString("      - .env\n")
		}
		for _, ef := range envFiles {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(ef)))
		}
	}

	if len(volumes) > 0 {
		sb.WriteString("    volumes:\n")
		for _, v := range volumes {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(v)))
		}
	}

	if len(labels) > 0 {
		sort.Strings(labels)
		sb.WriteString("    labels:\n")
		for _, l := range labels {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(l)))
		}
	}

	if len(capAdd) > 0 {
		sb.WriteString("    cap_add:\n")
		for _, c := range capAdd {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(c)))
		}
	}
	if len(capDrop) > 0 {
		sb.WriteString("    cap_drop:\n")
		for _, c := range capDrop {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(c)))
		}
	}

	if memory != "" || cpus != "" {
		sb.WriteString("    deploy:\n")
		sb.WriteString("      resources:\n")
		sb.WriteString("        limits:\n")
		if cpus != "" {
			fmt.Fprintf(&sb, "          cpus: %s\n", yamlSafe(cleanSingleLine(cpus)))
		}
		if memory != "" {
			fmt.Fprintf(&sb, "          memory: %s\n", yamlSafe(cleanSingleLine(memory)))
		}
	}

	if len(cmdArgs) > 0 {
		sb.WriteString("    command:\n")
		for _, a := range cmdArgs {
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(a)))
		}
	}

	if network != "" {
		if network == "host" || network == "none" || network == "bridge" {
			fmt.Fprintf(&sb, "    network_mode: %s\n", yamlSafe(network))
		} else {
			sb.WriteString("    networks:\n")
			fmt.Fprintf(&sb, "      - %s\n", yamlSafe(cleanSingleLine(network)))
			fmt.Fprintf(&sb, "\nnetworks:\n  %s:\n    external: true\n", yamlSafe(cleanSingleLine(network)))
		}
	}

	if len(env) == 0 {
		env = nil
	}
	return model.ComposeConvertResult{
		StackName:   stackName,
		ComposeYAML: sb.String(),
		Env:         env,
		Warnings:    warnings,
	}, nil
}

func splitShellWords(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	quote := byte(0)

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'', '"':
			quote = c
			inToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				inToken = true
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote in docker run command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func sanitizeStackSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-_")
	if len(s) > 48 {
		s = s[:48]
	}
	if s != "" && (s[0] == '-' || s[0] == '_') {
		s = "app" + s
	}
	if model.ValidateName(s) != nil {
		return ""
	}
	return s
}

func cleanSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "")
}

func yamlSafe(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
