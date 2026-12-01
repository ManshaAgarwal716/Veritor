import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        background: "#050507",
        foreground: "#f3f4f6",
        surface: {
          950: "#050507",
          900: "#09090D",
          850: "#0D0D13",
          800: "#12121A",
          750: "#191920",
          border: "#2a1720",
          "border-subtle": "#1d1016",
          "border-strong": "#4b1c2a",
        },
        violet: {
          300: "#ffb5c5",
          400: "#ff5272",
          500: "#ff1744",
          600: "#d50032",
          700: "#b0002b",
          800: "#8a0828",
          900: "#4a071b",
          950: "#210710",
        },
        lavender: {
          200: "#ffd8df",
          300: "#ff9eb2",
          400: "#ff5272",
          500: "#ff1744",
        },
        soc: {
          critical: "#f43f5e",
          "critical-bg": "#240b12",
          "critical-border": "#4a1220",
          high: "#f97316",
          "high-bg": "#251208",
          "high-border": "#4e230e",
          medium: "#eab308",
          "medium-bg": "#231a08",
          "medium-border": "#47350d",
          low: "#94a3b8",
          "low-bg": "#141722",
          "low-border": "#252c3f",
          info: "#818cf8",
          "info-bg": "#12142d",
          "info-border": "#272a5a",
          verified: "#10b981",
          "verified-bg": "#091e17",
          "verified-border": "#123c2e",
        },
        cyber: {
          dark: "#050507",
          card: "#0f121c",
          border: "#2a1720",
          muted: "#64748b",
          neonGreen: "#10b981",
          neonCyan: "#ff1744",
          neonRose: "#f43f5e",
          neonAmber: "#f59e0b",
        },
      },
      fontFamily: {
        sans: [
          "Avenir Next",
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          '"Segoe UI"',
          "Roboto",
          '"Helvetica Neue"',
          "Arial",
          "sans-serif",
        ],
        mono: [
          '"JetBrains Mono"',
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
      boxShadow: {
        glow: "0 0 20px -5px rgba(255, 23, 68, 0.25)",
        "glow-sm": "0 0 10px -2px rgba(255, 23, 68, 0.2)",
      },
    },
  },
  plugins: [],
};

export default config;

