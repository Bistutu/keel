const i18n = {
  zh: {
    heroTitle: '透明 · 可回滚 · 对人和 AI 都友好',
    heroSub: '单个静态 Go 二进制服务器控制面，17 个现代化卡片式懒加载视图（启动壳 52.4 KiB gz）。站点、容器、数据库、计划任务与防火墙规则清晰可回滚。',
    ctaStart: '快速开始',
    capLight: '现代化卡片式 UI 与 ACME / Let\'s Encrypt v2 证书（v1.1.2）',
    capDark: 'SSH 漂移检测与快照回滚时间线（深色）',
    featHeading: '解决传统服务器面板的核心痛点',
    f1: '真实 Caddy/Nginx 驱动，支持多上游负载均衡、重定向、IP Rules、basic_auth、gzip、限流、纯标准库 Let\'s Encrypt v2（HTTP-01 / DNS-01）与访问统计。',
    f2: 'MySQL/MariaDB/Postgres/Redis/SQLite 管理，密码隔离保管、默认只读工作台、0600 gzip 备份、docker run 转换及 24 款双语离线应用模板。',
    f3: '20 个分组 MCP 工具（含只读数据库与安全检查）、6 静态资源、4 URI 模板与 6 Prompt（stdio/HTTP），支持 24h TTL 与 LIFO 补偿回滚。',
    f4: 'sshd_config Diff/备份/sshd -t、authorized_keys 管理、Fail2ban 解封、/etc/hosts 编辑、系统工具箱，以及 nft/ufw/iptables 驱动与 60s Deadman 回滚。',
    f5: '1m–24h 联动 SVG 面积图、进程与系统更新检测、SSL/TLS 到期检查、Docker 网络/卷创建，以及 Webhook/Slack/Discord/Telegram 告警。',
    f6: '批量文件操作、.keel-trash 回收站、安全解压、防 SSRF 远程下载、零 CGO Linux PTY（非 Linux 回退 pipe）、快捷命令片段与 KEELENC2 备份。',
    cmpHeading: '与传统面板的核心差异',
    qsHeading: '30 秒快速启动',
    mcpHeading: '接入 Claude Code / Cursor / Codex / Antigravity',
  },
  en: {},
};

const themeKey = 'keel_site_theme';
const root = document.documentElement;
let lang = 'en';

const savedTheme = localStorage.getItem(themeKey) || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
root.dataset.theme = savedTheme;

document.querySelectorAll('[data-i18n]').forEach((el) => {
  i18n.en[el.dataset.i18n] = el.textContent.trim();
});

document.getElementById('theme-btn')?.addEventListener('click', () => {
  const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
  root.dataset.theme = next;
  localStorage.setItem(themeKey, next);
});

document.getElementById('lang-btn')?.addEventListener('click', (e) => {
  lang = lang === 'en' ? 'zh' : 'en';
  e.currentTarget.textContent = lang === 'en' ? '中文' : 'EN';
  const t = i18n[lang];
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    if (t[el.dataset.i18n]) el.textContent = t[el.dataset.i18n];
  });
});

document.querySelectorAll('[data-copy]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(btn.dataset.copy || '');
      const prev = btn.textContent;
      btn.textContent = lang === 'zh' ? '已复制' : 'Copied';
      setTimeout(() => { btn.textContent = prev; }, 1400);
    } catch { /* ignore */ }
  });
});
