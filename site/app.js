const i18n = {
  zh: {
    heroTitle: '透明 · 可回滚 · 对人和 AI 都友好',
    heroSub: '单个 ~7 MB 静态 Go 二进制服务器控制面。所有站点、Compose 应用、systemd 服务与防火墙规则都以可读文件保存在磁盘，随时卸载 Keel，服务照常运行。',
    ctaStart: '快速开始',
    capLight: '异常优先总览、趋势 Sparkline 与服务路由拓扑（浅色）',
    capDark: 'SSH 漂移检测与快照回滚时间线（深色）',
    featHeading: '解决传统服务器面板的核心痛点',
    f1: '所有规则均生成标准 Caddyfile、Nginx、compose.yaml、systemd 与 nftables 配置，可选本地 Git 跟踪。',
    f2: '变更前先做 dry-run 校验、统一/并排 Diff 对比，并可展开等效原生命令。',
    f3: '受保护 SSH 端口、乐观锁防覆盖、DOCKER-USER 防护链，断网未确认 60 秒自动回滚。',
    f4: '13 个精简 MCP 工具（stdio + HTTP），默认 propose_only 仅提交提案，人类审阅 Diff 后执行。',
    f5: '半夜 SSH 手改配置不再被静默覆盖；SHA-256 自动检出漂移，一键采纳或回滚。',
    f6: '纯标准库 tar.gz 与 AES-256-GCM 加密归档、恢复预检与前置安全快照，支持 5 字段 Cron 自动裁剪。',
    cmpHeading: '与传统面板的核心差异',
    qsHeading: '30 秒快速启动',
    mcpHeading: '接入 Claude Code / Cursor / Codex',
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
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = prev; }, 1400);
    } catch { /* ignore */ }
  });
});
