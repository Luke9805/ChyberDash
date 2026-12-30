import type { Metadata } from "next";
import { DM_Mono, Manrope } from "next/font/google";
import "./globals.css";

// next/font scarica i font durante la build e li serve in locale: a runtime non ci sono richieste esterne (RNF-4).
const manrope = Manrope({
  variable: "--font-manrope",
  subsets: ["latin"],
});

const dmMono = DM_Mono({
  variable: "--font-dm-mono",
  subsets: ["latin"],
  weight: ["400", "500"],
});

export const metadata: Metadata = {
  title: "CyberDash",
  description: "Monitoraggio della rete con Nmap, Nikto e un LLM locale",
  icons: { icon: { url: "/logo.svg", type: "image/svg+xml" } },
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="it" className={`${manrope.variable} ${dmMono.variable} antialiased`}>
      <body>{children}</body>
    </html>
  );
}
