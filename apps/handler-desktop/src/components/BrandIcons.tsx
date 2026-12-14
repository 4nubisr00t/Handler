import React, { useState } from "react";
import handlerLogoImg from "../assets/handler-logo.png";

interface HandlerLogoProps {
  variant?: "mark" | "full";
  className?: string;
  size?: number;
}

/**
 * Official Handler Logo from Image 8 (`src/assets/handler-logo.png`)
 * with automatic light-theme inversion support.
 */
export const HandlerLogo: React.FC<HandlerLogoProps> = ({
  variant = "mark",
  className = "",
  size = 20,
}) => {
  const mark = (
    <img
      src={handlerLogoImg}
      alt="Handler Logo"
      width={size}
      height={size}
      style={{ width: size, height: size }}
      className={`handler-logo-img rounded-lg object-cover shrink-0 select-none ${
        variant === "mark" ? className : ""
      }`}
      draggable={false}
    />
  );

  if (variant === "mark") {
    return mark;
  }

  return (
    <div className={`inline-flex items-center gap-3 select-none ${className}`}>
      {mark}
      <div className="text-left leading-tight">
        <div
          className="text-base font-bold tracking-[0.18em]"
          style={{ color: "var(--brand-logo-primary, #e5e7eb)" }}
        >
          HANDLER
        </div>
        <div className="text-[9px] font-medium tracking-[0.16em] text-[var(--text-muted)] uppercase">
          THE BEST AI PENETRATION AGENT
        </div>
      </div>
    </div>
  );
};

interface BrandIconProps {
  id: string;
  size?: number;
  className?: string;
}

/**
 * Fallback terminal box icon (`>_` in rounded dark-gray square) for agents/tools without a logo.
 */
export const TerminalFallbackIcon: React.FC<{ size?: number; className?: string }> = ({
  size = 24,
  className = "",
}) => (
  <span
    style={{ width: size, height: size }}
    className={`inline-flex items-center justify-center rounded-lg bg-[#2a2a2e] border border-white/10 text-[#d4d4d8] font-mono font-bold shrink-0 select-none ${className}`}
    aria-hidden="true"
  >
    <svg width={Math.round(size * 0.65)} height={Math.round(size * 0.65)} viewBox="0 0 20 20" fill="none">
      <path
        d="M4.5 6.5L8.5 10L4.5 13.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M10.5 13.5H15.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  </span>
);

/**
 * Loads a bundled SVG/PNG or official network brand logo and degrades cleanly to `>_` on error.
 */
export const SmartBrandImg: React.FC<{
  src: string;
  alt: string;
  size: number;
  className?: string;
}> = ({ src, alt, size, className = "" }) => {
  const [failed, setFailed] = useState(false);

  if (!src || failed) {
    return <TerminalFallbackIcon size={size} className={className} />;
  }

  return (
    <span
      style={{ width: size, height: size }}
      className={`inline-flex items-center justify-center rounded-lg bg-[#222226] border border-white/10 overflow-hidden shrink-0 select-none ${className}`}
    >
      <img
        src={src}
        alt={alt}
        width={Math.round(size * 0.78)}
        height={Math.round(size * 0.78)}
        style={{
          width: Math.round(size * 0.78),
          height: Math.round(size * 0.78),
        }}
        className="object-contain"
        loading="lazy"
        draggable={false}
        onError={() => setFailed(true)}
      />
    </span>
  );
};

const AGENT_ICON_MAP: Record<string, string> = {
  claude: "/icons/claudecode-color.svg",
  claude_code: "/icons/claudecode-color.svg",
  claude_desktop: "/icons/claude-color.svg",
  codex: "/icons/codex-color.svg",
  antigravity: "/icons/antigravity-color.svg",
  antigravity_cli: "/icons/antigravity-color.svg",
  opencode: "/icons/opencode.svg",
  cursor: "/icons/cursor.svg",
  vscode: "/icons/vscode.svg",
  code: "/icons/vscode.svg",
  jetbrains: "/icons/air.svg",
  jetbrains_air: "/icons/air.svg",
  air: "/icons/air.svg",
  openclaw: "/icons/openclaw.svg",
  grok: "/icons/grok.svg",
  gork: "/icons/grok.svg",
  gemini: "/icons/geminicli-color.svg",
  gemini_cli: "/icons/geminicli-color.svg",
  cyberstrike: "/icons/cyberstrike.png",
  pi: "/icons/pi.svg",
  hermes: "/icons/hermes.png",
  deepseek_harness: "/icons/deepseek-color.svg",
  deepseek: "/icons/deepseek-color.svg",
};

/**
 * Official brand logo icons for external CLI/IDE Agents (matching Magpie + `>_` fallback).
 */
export const AgentBrandIcon: React.FC<BrandIconProps> = ({
  id,
  size = 24,
  className = "",
}) => {
  const norm = id.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (norm === "handler") {
    return <HandlerLogo size={size} className={className} />;
  }

  const exact = AGENT_ICON_MAP[norm];
  if (exact) {
    return <SmartBrandImg src={exact} alt={id} size={size} className={className} />;
  }
  for (const [k, src] of Object.entries(AGENT_ICON_MAP)) {
    if (norm.includes(k)) {
      return <SmartBrandImg src={src} alt={id} size={size} className={className} />;
    }
  }
  return <TerminalFallbackIcon size={size} className={className} />;
};

const TOOL_ICON_MAP: Record<string, string> = {
  nmap: "https://nmap.org/images/sitelogo-nmap.svg",
  masscan: "https://github.com/robertdavidgraham.png?size=64",
  subfinder: "https://avatars.githubusercontent.com/u/50994705?s=64",
  httpx: "https://avatars.githubusercontent.com/u/50994705?s=64",
  nuclei: "https://avatars.githubusercontent.com/u/50994705?s=64",
  ffuf: "https://github.com/ffuf.png?size=64",
  feroxbuster: "https://github.com/epi052.png?size=64",
  sqlmap: "https://github.com/sqlmapproject.png?size=64",
  nikto: "https://github.com/sullo.png?size=64",
  hydra: "https://github.com/vanhauser-thc.png?size=64",
  john: "https://github.com/openwall.png?size=64",
  hashcat: "https://github.com/hashcat.png?size=64",
  jwt_tool: "https://github.com/ticarpi.png?size=64",
  gdb: "https://www.gnu.org/graphics/heckert_gnu.transp.small.png",
  radare2: "https://github.com/radareorg.png?size=64",
  r2: "https://github.com/radareorg.png?size=64",
  binwalk: "https://github.com/ReFirmLabs.png?size=64",
  impacket: "https://github.com/fortra.png?size=64",
  nxc: "https://github.com/Pennyw0rth.png?size=64",
  netexec: "https://github.com/Pennyw0rth.png?size=64",
  chisel: "https://github.com/jpillora.png?size=64",
  mitmproxy: "https://github.com/mitmproxy.png?size=64",
  tshark: "https://www.wireshark.org/assets/images/wireshark-logo.png",
  wireshark: "https://www.wireshark.org/assets/images/wireshark-logo.png",
  curl: "/icons/curl.svg",
  github: "/icons/github.svg",
};

/**
 * Security tool icon loader using official network/bundled logos with automatic `>_` fallback.
 */
export const ToolBrandIcon: React.FC<
  BrandIconProps & { binary?: string }
> = ({ id, binary, size = 28, className = "" }) => {
  const candidates = [
    id.trim().toLowerCase(),
    binary?.trim().toLowerCase() ?? "",
  ];
  for (const key of candidates) {
    if (!key) continue;
    if (TOOL_ICON_MAP[key]) {
      return (
        <SmartBrandImg
          src={TOOL_ICON_MAP[key]}
          alt={id}
          size={size}
          className={className}
        />
      );
    }
    for (const [k, src] of Object.entries(TOOL_ICON_MAP)) {
      if (key.includes(k)) {
        return <SmartBrandImg src={src} alt={id} size={size} className={className} />;
      }
    }
  }
  return <TerminalFallbackIcon size={size} className={className} />;
};

/**
 * Provider brand badge using real Magpie SVG/PNG icons with `>_` fallback.
 */
export const ProviderBrandIcon: React.FC<BrandIconProps> = ({
  id,
  size = 16,
  className = "",
}) => {
  const norm = id.trim().toLowerCase();

  if (norm.includes("handler")) {
    return <HandlerLogo size={size} className={className} />;
  }
  if (norm.includes("magpie")) {
    return <SmartBrandImg src="/icons/magpie.svg" alt="Magpie" size={size} className={className} />;
  }
  if (norm.includes("typesafe") || norm.includes("jev")) {
    return <SmartBrandImg src="/icons/typesafe.png" alt="TypeSafe JEV" size={size} className={className} />;
  }
  if (norm.includes("deepseek")) {
    return <SmartBrandImg src="/icons/deepseek-color.svg" alt="DeepSeek" size={size} className={className} />;
  }
  if (norm.includes("glm") || norm.includes("zhipu")) {
    return <SmartBrandImg src="/icons/zhipu-color.svg" alt="Zhipu GLM" size={size} className={className} />;
  }
  if (norm.includes("qwen")) {
    return <SmartBrandImg src="/icons/qwen-color.svg" alt="Qwen" size={size} className={className} />;
  }
  if (norm.includes("ollama")) {
    return <SmartBrandImg src="/icons/ollama.svg" alt="Ollama" size={size} className={className} />;
  }
  if (norm.includes("strata") || norm.includes("local") || norm.includes("llama")) {
    return <SmartBrandImg src="/icons/llamacpp.svg" alt="Local Strata" size={size} className={className} />;
  }
  if (norm.includes("anthropic") || norm.includes("claude")) {
    return <SmartBrandImg src="/icons/anthropic.svg" alt="Anthropic" size={size} className={className} />;
  }
  if (norm.includes("openai") || norm.includes("gpt") || norm.includes("codex")) {
    return <SmartBrandImg src="/icons/openai.svg" alt="OpenAI" size={size} className={className} />;
  }
  if (norm.includes("google") || norm.includes("gemini")) {
    return <SmartBrandImg src="/icons/google-color.svg" alt="Google" size={size} className={className} />;
  }
  if (norm.includes("minimax")) {
    return <SmartBrandImg src="/icons/minimax-color.svg" alt="MiniMax" size={size} className={className} />;
  }
  if (norm.includes("grok") || norm.includes("xai")) {
    return <SmartBrandImg src="/icons/xai.svg" alt="xAI" size={size} className={className} />;
  }

  return <TerminalFallbackIcon size={size} className={className} />;
};

export interface PresetSubagentMeta {
  id: string;
  label: string;
  shortRole: string;
  description: string;
  accent: string;
  variant:
    | "diamond"
    | "lattice"
    | "prism"
    | "hex"
    | "spark"
    | "shield"
    | "neural_shield";
}

export const PRESET_SUBAGENTS: PresetSubagentMeta[] = [
  {
    id: "recon_scout",
    label: "Recon Scout · 侦察侦探",
    shortRole: "Recon Scout",
    description: "优先调用 Kali MCP 与只读探测，梳理攻击面、接口与指纹",
    accent: "#38bdf8",
    variant: "diamond",
  },
  {
    id: "web_auditor",
    label: "Web Auditor · Web 漏洞专家",
    shortRole: "Web Auditor",
    description: "专注 SQLi / SSRF / 认证绕过 / 文件读取 / RCE 与 HTTP 差分",
    accent: "#a855f7",
    variant: "lattice",
  },
  {
    id: "crypto_decoder",
    label: "Crypto Decoder · 密码解码专家",
    shortRole: "Crypto Decoder",
    description: "优先调用 CyberChef MCP 与脚本，处理多层编码、JWT、签名与密码学",
    accent: "#f59e0b",
    variant: "prism",
  },
  {
    id: "pwn_reverse",
    label: "Pwn & Reverse · 二进制逆向专家",
    shortRole: "Pwn & Reverse",
    description: "专注 ELF / WASM / APK 逆向分析、ROP 与 pwntools 漏洞利用",
    accent: "#f43f5e",
    variant: "hex",
  },
  {
    id: "exploit_builder",
    label: "Exploit Builder · 脚本利用工程师",
    shortRole: "Exploit Builder",
    description: "编写、运行并验证端到端 PoC / Exploit 与 Flag 取证脚本",
    accent: "#10b981",
    variant: "spark",
  },
  {
    id: "forensics_observer",
    label: "Observer · 只读审计复核员",
    shortRole: "Observer",
    description: "零修改复核证据路径、HardGate 结论与产物完整性",
    accent: "#818cf8",
    variant: "shield",
  },
  {
    id: "ai_security_auditor",
    label: "AI Security · AI 安全专家",
    shortRole: "AI Security",
    description:
      "参考朱雀 A.I.G 方法论：AI 基础设施指纹与 CVE 评估、Skill/MCP 意图一致性审计、提示词与 RAG 注入防护评估",
    accent: "#06b6d4",
    variant: "neural_shield",
  },
];

/**
 * Crisp geometric emblem for preset specialist subagents (Figure 3 & 4 style)
 * or official CLI brand icon for external CLI agents (claude / codex / gemini / opencode).
 */
export const SubagentGlyphIcon: React.FC<{
  kind: string;
  size?: number;
  className?: string;
}> = ({ kind, size = 20, className = "" }) => {
  const norm = kind.trim().toLowerCase().replace(/[\s-]+/g, "_");

  // External CLI agents get their real brand logo
  if (
    norm.includes("claude") ||
    norm.includes("codex") ||
    norm.includes("gemini") ||
    norm.includes("opencode") ||
    norm.includes("cyberstrike") ||
    norm.includes("openclaw") ||
    norm.includes("grok") ||
    norm.includes("gork") ||
    norm.includes("hermes") ||
    norm.includes("deepseek") ||
    norm === "pi" ||
    norm.startsWith("pi_") ||
    norm.includes("antigravity")
  ) {
    const brandId = norm.includes("claude")
      ? "claude"
      : norm.includes("codex")
        ? "codex"
        : norm.includes("gemini")
          ? "gemini"
          : norm.includes("opencode")
            ? "opencode"
            : norm.includes("cyberstrike")
              ? "cyberstrike"
              : norm.includes("grok") || norm.includes("gork")
                ? "grok"
                : norm.includes("openclaw")
                  ? "openclaw"
                  : norm.includes("hermes")
                    ? "hermes"
                    : norm.includes("deepseek")
                      ? "deepseek_harness"
                      : norm === "pi" || norm.startsWith("pi_")
                        ? "pi"
                        : "antigravity";
    return <AgentBrandIcon id={brandId} size={size} className={className} />;
  }

  // Deterministic specialist / role mapping
  let variant: PresetSubagentMeta["variant"] = "diamond";
  let c1 = "#a855f7";
  let c2 = "#6366f1";
  if (norm.includes("ai_security") || norm.includes("aig") || norm.includes("llm_audit")) {
    variant = "neural_shield";
    c1 = "#22d3ee";
    c2 = "#0284c7";
  } else if (norm.includes("recon") || norm.includes("scout")) {
    variant = "diamond";
    c1 = "#38bdf8";
    c2 = "#6366f1";
  } else if (norm.includes("web") || norm.includes("audit") || norm.includes("soldier")) {
    variant = "lattice";
    c1 = "#c084fc";
    c2 = "#7c3aed";
  } else if (norm.includes("crypto") || norm.includes("decod") || norm.includes("chef")) {
    variant = "prism";
    c1 = "#fbbf24";
    c2 = "#f97316";
  } else if (norm.includes("pwn") || norm.includes("rev")) {
    variant = "hex";
    c1 = "#fb7185";
    c2 = "#e11d48";
  } else if (norm.includes("exploit") || norm.includes("build") || norm.includes("general")) {
    variant = "spark";
    c1 = "#34d399";
    c2 = "#0ea5e9";
  } else if (norm.includes("observer") || norm.includes("forensic") || norm.includes("review")) {
    variant = "shield";
    c1 = "#818cf8";
    c2 = "#4f46e5";
  }

  return (
    <span
      style={{ width: size, height: size }}
      className={`inline-flex items-center justify-center shrink-0 select-none ${className}`}
      aria-hidden="true"
    >
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
        {variant === "diamond" && (
          <>
            <polygon points="12,3 15.5,7.5 12,11 8.5,7.5" fill={c1} opacity="0.95" />
            <polygon points="12,13 15.5,16.5 12,21 8.5,16.5" fill={c2} opacity="0.95" />
            <polygon points="3,12 7.5,8.5 11,12 7.5,15.5" fill={c2} opacity="0.85" />
            <polygon points="13,12 16.5,8.5 21,12 16.5,15.5" fill={c1} opacity="0.85" />
            <circle cx="12" cy="12" r="1.6" fill="#f8fafc" />
          </>
        )}
        {variant === "lattice" && (
          <>
            <circle cx="12" cy="4.5" r="2.1" fill={c1} />
            <circle cx="7.5" cy="9" r="2.1" fill={c2} />
            <circle cx="16.5" cy="9" r="2.1" fill={c1} />
            <circle cx="4.5" cy="12" r="1.9" fill={c2} opacity="0.85" />
            <circle cx="12" cy="12" r="2.3" fill="#e9d5ff" />
            <circle cx="19.5" cy="12" r="1.9" fill={c1} opacity="0.85" />
            <circle cx="7.5" cy="15" r="2.1" fill={c1} />
            <circle cx="16.5" cy="15" r="2.1" fill={c2} />
            <circle cx="12" cy="19.5" r="2.1" fill={c2} />
          </>
        )}
        {variant === "prism" && (
          <>
            <polygon points="12,2.5 21,12 12,21.5 3,12" fill={c2} opacity="0.3" stroke={c1} strokeWidth="1.6" />
            <polygon points="12,6.5 17.5,12 12,17.5 6.5,12" fill={c1} opacity="0.9" />
            <circle cx="12" cy="12" r="2" fill="#18181b" />
          </>
        )}
        {variant === "hex" && (
          <>
            <polygon points="12,2.5 20,7 20,17 12,21.5 4,17 4,7" fill={c2} opacity="0.28" stroke={c1} strokeWidth="1.6" />
            <polygon points="12,7 16.5,9.5 16.5,14.5 12,17 7.5,14.5 7.5,9.5" fill={c1} opacity="0.92" />
          </>
        )}
        {variant === "spark" && (
          <>
            <path d="M12 2.5L14.8 9.2L21.5 12L14.8 14.8L12 21.5L9.2 14.8L2.5 12L9.2 9.2L12 2.5Z" fill={c1} opacity="0.95" />
            <circle cx="12" cy="12" r="2.2" fill={c2} />
          </>
        )}
        {variant === "shield" && (
          <>
            <path d="M12 3L19.5 6.2V12.2C19.5 16.6 16.2 19.9 12 21.3C7.8 19.9 4.5 16.6 4.5 12.2V6.2L12 3Z" fill={c2} opacity="0.35" stroke={c1} strokeWidth="1.6" />
            <polygon points="12,7.5 15.5,11.5 12,15.5 8.5,11.5" fill={c1} />
          </>
        )}
        {variant === "neural_shield" && (
          <>
            <path d="M12 2.5L20 5.8V12.1C20 16.9 16.5 20.3 12 21.6C7.5 20.3 4 16.9 4 12.1V5.8L12 2.5Z" fill={c2} opacity="0.28" stroke={c1} strokeWidth="1.6" />
            <line x1="8.5" y1="9.5" x2="12" y2="12" stroke={c1} strokeWidth="1.2" />
            <line x1="15.5" y1="9.5" x2="12" y2="12" stroke={c1} strokeWidth="1.2" />
            <line x1="12" y1="12" x2="12" y2="16.2" stroke={c1} strokeWidth="1.2" />
            <circle cx="8.5" cy="9.5" r="1.5" fill={c1} />
            <circle cx="15.5" cy="9.5" r="1.5" fill={c1} />
            <circle cx="12" cy="12" r="1.8" fill="#e0f2fe" />
            <circle cx="12" cy="16.2" r="1.5" fill={c1} />
          </>
        )}
      </svg>
    </span>
  );
};

const MCP_ICON_RULES: Array<[string[], string]> = [
  [["docker"], "/icons/mcp/docker.svg"],
  [["kali"], "/icons/mcp/kali.svg"],
  [["cyberchef"], "/icons/mcp/cyberchef.png"],
  [["cve", "nvd"], "/icons/mcp/cve.png"],
  [["kb", "知识"], "/icons/mcp/kb.svg"],
  [["ida", "re-mcp", "hexrays"], "/icons/mcp/ida.png"],
  [["rea"], "/icons/mcp/rea.png"],
  [["yakit", "yaklang"], "/icons/mcp/yakit.png"],
  [["playwright"], "/icons/mcp/playwright.svg"],
  [["semgrep"], "/icons/mcp/semgrep.png"],
  [["trivy", "aqua"], "/icons/mcp/trivy.png"],
  [["aig", "zhuque", "tencent"], "/icons/mcp/aig.png"],
  [["jadx", "apk"], "/icons/mcp/jadx.png"],
  [["cloud", "k8s", "kubernetes", "aws"], "/icons/mcp/kubernetes.svg"],
  [["osint", "nuclei", "shodan", "projectdiscovery"], "/icons/mcp/osint.png"],
  [["fetch", "web-recon"], "/icons/mcp/fetch.svg"],
  [["codex", "redteam"], "/icons/codex-color.svg"],
  [["github"], "/icons/github.svg"],
  [["memory", "sequential", "thinking", "filesystem"], "/icons/mcp/memory.svg"],
];

/**
 * Authentic downloaded official brand logos for every Handler Built-in, Discover, and external MCP server.
 */
export const McpBrandIcon: React.FC<{ id: string; name?: string; size?: number; className?: string }> = ({
  id,
  name = "",
  size = 24,
  className = "",
}) => {
  const key = `${id} ${name}`.toLowerCase();
  for (const [patterns, src] of MCP_ICON_RULES) {
    if (patterns.some((p) => key.includes(p))) {
      return <SmartBrandImg src={src} alt={name || id} size={size} className={className} />;
    }
  }
  return <SmartBrandImg src="/icons/mcp/memory.svg" alt={name || id} size={size} className={className} />;
};
