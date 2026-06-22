"use client";

import * as React from "react";
import {
  Bot,
  Send,
  Sparkles,
  FileSearch,
  ShieldQuestion,
  Gauge,
  ListChecks,
  PlayCircle,
  Loader2,
  AlertTriangle,
} from "lucide-react";
import { Shell } from "@/components/layout/shell";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Separator } from "@/components/ui/separator";
import { cn } from "@/lib/utils";
import { type AiMessage } from "@/lib/mock-data";
import {
  getConversation,
  getSuggestedPrompts,
  runInvestigation,
  type InvestigationResult,
} from "@/lib/api/ai-investigation";

// Primary incident this panel runs investigations against.
const INCIDENT_ID = "INC-2114";

function formatTime(ts: string) {
  return new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function MessageBubble({ message }: { message: AiMessage }) {
  const isAi = message.role === "ai";
  return (
    <div className={cn("flex gap-3", isAi ? "flex-row" : "flex-row-reverse")}>
      <Avatar className="mt-0.5 h-8 w-8 shrink-0">
        <AvatarFallback className={isAi ? "bg-primary/15 text-primary" : ""}>
          {isAi ? <Bot className="h-4 w-4" /> : "PN"}
        </AvatarFallback>
      </Avatar>
      <div className={cn("flex max-w-[80%] flex-col gap-1.5", isAi ? "items-start" : "items-end")}>
        <div
          className={cn(
            "rounded-lg border px-3.5 py-2.5 text-sm leading-relaxed",
            isAi
              ? "border-border bg-card text-foreground"
              : "border-primary/30 bg-primary/10 text-foreground"
          )}
        >
          {message.content}
        </div>
        {message.evidence && message.evidence.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {message.evidence.map((ev) => (
              <Badge key={ev.label} variant="outline" className="gap-1 normal-case">
                <FileSearch className="h-3 w-3" />
                {ev.label}
              </Badge>
            ))}
          </div>
        )}
        <span className="px-1 text-[11px] text-muted-foreground">{formatTime(message.timestamp)}</span>
      </div>
    </div>
  );
}

const UNAVAILABLE_MESSAGE = "Investigation service unavailable.";

export default function AiInvestigationPage() {
  const [messages, setMessages] = React.useState<AiMessage[]>([]);
  const [suggestedPrompts, setSuggestedPrompts] = React.useState<string[]>([]);
  const [draft, setDraft] = React.useState("");

  const [loadingConversation, setLoadingConversation] = React.useState(true);
  const [conversationError, setConversationError] = React.useState<string | null>(null);

  const [result, setResult] = React.useState<InvestigationResult | null>(null);
  const [runLoading, setRunLoading] = React.useState(false);
  const [runError, setRunError] = React.useState<string | null>(null);

  const scrollRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoadingConversation(true);
      setConversationError(null);
      try {
        const [conversation, prompts] = await Promise.all([getConversation(), getSuggestedPrompts()]);
        if (cancelled) return;
        setMessages(conversation);
        setSuggestedPrompts(prompts);
      } catch {
        if (cancelled) return;
        setConversationError(UNAVAILABLE_MESSAGE);
      } finally {
        if (!cancelled) setLoadingConversation(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  React.useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, runLoading]);

  function handleComposerSend() {
    if (!draft.trim()) return;
    setMessages((prev) => [
      ...prev,
      {
        id: `local-${Date.now()}`,
        role: "analyst",
        content: draft.trim(),
        timestamp: new Date().toISOString(),
      },
    ]);
    setDraft("");
  }

  async function handleRunInvestigation() {
    setRunError(null);
    setRunLoading(true);
    try {
      const investigation = await runInvestigation(INCIDENT_ID);
      setMessages((prev) => [...prev, investigation.message]);
      setResult(investigation);
    } catch {
      setRunError(UNAVAILABLE_MESSAGE);
    } finally {
      setRunLoading(false);
    }
  }

  return (
    <Shell title="AI Investigation" showTicker={false}>
      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        {/* Chat column */}
        <Card className="flex h-[calc(100vh-160px)] flex-col">
          <CardHeader className="border-b border-border pb-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary/15 text-primary">
                <Bot className="h-4 w-4" />
              </div>
              <div>
                <CardTitle className="text-base">Gadiel SOC</CardTitle>
                <p className="text-xs text-muted-foreground">
                  Investigating {INCIDENT_ID} · context-aware over current case data
                </p>
              </div>
              <Button
                size="sm"
                className="ml-auto gap-1.5"
                onClick={handleRunInvestigation}
                disabled={runLoading}
              >
                {runLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <PlayCircle className="h-3.5 w-3.5" />
                )}
                {runLoading ? "Investigating…" : "Run Investigation"}
              </Button>
            </div>
            {runError && (
              <div className="mt-3 flex items-start gap-2 rounded-md border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{runError}</span>
              </div>
            )}
          </CardHeader>

          <CardContent className="flex-1 overflow-hidden py-0">
            <div ref={scrollRef} className="h-full space-y-5 overflow-y-auto py-5">
              {loadingConversation && (
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Loading conversation…
                </div>
              )}
              {conversationError && !loadingConversation && (
                <div className="flex items-start gap-2 rounded-md border border-critical/30 bg-critical/10 px-3 py-2.5 text-sm text-critical">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{conversationError}</span>
                </div>
              )}
              {messages.map((m) => (
                <MessageBubble key={m.id} message={m} />
              ))}
              {runLoading && (
                <div className="flex gap-3">
                  <Avatar className="mt-0.5 h-8 w-8 shrink-0">
                    <AvatarFallback className="bg-primary/15 text-primary">
                      <Bot className="h-4 w-4" />
                    </AvatarFallback>
                  </Avatar>
                  <div className="flex items-center gap-1.5 rounded-lg border border-border bg-card px-3.5 py-2.5">
                    <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary" />
                    <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary [animation-delay:150ms]" />
                    <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary [animation-delay:300ms]" />
                  </div>
                </div>
              )}
            </div>
          </CardContent>

          <div className="border-t border-border p-4">
            <div className="flex items-end gap-2">
              <Textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    handleComposerSend();
                  }
                }}
                placeholder="Add a note to this investigation..."
                className="min-h-11 resize-none"
              />
              <Button size="icon" onClick={handleComposerSend} disabled={!draft.trim()}>
                <Send className="h-4 w-4" />
              </Button>
            </div>
            {suggestedPrompts.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {suggestedPrompts.map((p) => (
                  <button
                    key={p}
                    onClick={() => setDraft(p)}
                    className="rounded-full border border-border-strong bg-elevated px-3 py-1 text-xs text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
                  >
                    {p}
                  </button>
                ))}
              </div>
            )}
          </div>
        </Card>

        {/* Sidebar */}
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Gauge className="h-4 w-4 text-primary" />
                Correlation confidence
              </CardTitle>
            </CardHeader>
            <CardContent>
              {result ? (
                <>
                  <div className="flex items-baseline gap-2">
                    <span className="text-3xl font-semibold text-foreground">{result.confidence}%</span>
                    <span className="text-xs text-muted-foreground">{result.confidenceLabel}</span>
                  </div>
                  <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-elevated">
                    <div
                      className="h-full rounded-full bg-primary"
                      style={{ width: `${result.confidence}%` }}
                    />
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{result.summary}</p>
                </>
              ) : (
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Run an investigation to generate findings for this case.
                </p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <ListChecks className="h-4 w-4 text-primary" />
                Recommended actions
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {result && result.recommendations.length > 0 ? (
                result.recommendations.map((action, i) => (
                  <div key={action} className="flex items-start gap-2.5 text-sm">
                    <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-border-strong text-[11px] text-muted-foreground">
                      {i + 1}
                    </span>
                    <span className="text-foreground">{action}</span>
                  </div>
                ))
              ) : (
                <p className="text-xs leading-relaxed text-muted-foreground">
                  No recommendations yet — run an investigation to generate findings.
                </p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <ShieldQuestion className="h-4 w-4 text-primary" />
                Ask Copilot about
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-1.5">
                {[INCIDENT_ID, "194.59.305.12", "update-cdn-sync.net", "app-srv-12"].map((t) => (
                  <Badge key={t} variant="info" className="normal-case">
                    {t}
                  </Badge>
                ))}
              </div>
              <Separator className="my-3" />
              <p className="flex items-start gap-2 text-xs leading-relaxed text-muted-foreground">
                <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
                Copilot reasons only over data already in your SOC tools — alerts, incidents, DNS/netflow
                logs, and threat intel feeds.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    </Shell>
  );
}