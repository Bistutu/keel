const i18n = {
  zh: {
    heroTitle: '透明 · 可回滚 · 对人和 AI 都友好',
    heroSub: '单个静态 Go 二进制服务器控制面，15 个按需懒加载视图（启动壳仅 45.7 KiB gz）。所有站点、Compose 应用、systemd 服务与防火墙规则均以可读文件落盘，随时卸载 Keel，服务照常运行。',
    ctaStart: '快速开始',
    capLight: '异常优先总览、分层监控图表与服务路由拓扑（浅色）',
    capDark: 'SSH 漂移检测与快照回滚时间线（深色）',
    featHeading: '解决传统服务器面板的核心痛点',
    f1: '生成标准 Caddyfile、Nginx、compose.yaml、systemd 与 nftables 配置，内置真实校验与重载驱动（缺少工具时诚实标记 dryrun），支持可选 Git 同步。',
    f2: '变更前 dry-run 校验、统一/并排 Diff v2 与等效原生命令；真实 nft/ufw/iptables 驱动、DOCKER-USER 防护链与 60s OS 级 Deadman 自动回滚。',
    f3: '18 个分组 MCP 工具、6 静态资源、4 URI 模板与 6 Prompt（stdio + HTTP），多步提案支持 24h TTL、高危确认与 LIFO 补偿回滚。',
    f4: '容器/镜像/卷/网络管理、纯 Go docker run → Compose 转换器，以及 16 款离线内置应用商店模板与脱敏 .env 管理。',
    f5: '1m–24h 联动 SVG 面积图、进程与系统更新检测、SSL/TLS 到期检查与自签发，以及带 SSRF 防护的 Webhook/Slack/Discord/Telegram 告警。',
    f6: '符号链接隔离的文件管理器、增量 SSE 日志流、白名单诊断与受控 pipe 模式 WS 终端（pty_available: false）、KEELENC2 流式加密备份与 Cron 运行日志。',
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
