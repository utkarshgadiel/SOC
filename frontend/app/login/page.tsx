"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ShieldHalf, Lock, Mail, ArrowRight, Radio, Activity, AlertTriangle, MailCheck } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { alerts } from "@/lib/mock-data";
import { cn } from "@/lib/utils";
import { login, AuthError } from "@/lib/auth";
import { loginWithGoogle } from "@/lib/auth";
import { resetPassword } from "@/lib/auth";

const dotColor: Record<string, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<AuthError | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      await login(email, password);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof AuthError ? err : new AuthError("auth/unknown", "Something went wrong. Please try again."));
      setLoading(false);
    }
  }

  const isUnverified = error?.code === "auth/email-not-verified";

  return (
    <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[1.1fr_1fr] bg-background">
      {/* Signature panel */}
      <div className="relative hidden flex-col justify-between overflow-hidden border-r border-border bg-card p-10 lg:flex grid-scan">
        <div className="absolute inset-0 bg-gradient-to-b from-transparent via-transparent to-background" />
        <div className="relative z-10 flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary/10 text-primary">
            <ShieldHalf className="h-4.5 w-4.5" />
          </div>
          <span className="font-mono text-base font-semibold tracking-wide text-foreground">GADIEL SOC</span>
        </div>

        <div className="relative z-10">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-border-strong bg-elevated/70 px-3 py-1 text-[11px] uppercase tracking-widest text-primary">
            <span className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse-dot" />
            Live telemetry
          </div>
          <h1 className="max-w-md text-3xl font-semibold leading-tight text-foreground">
            Every signal, correlated. <span className="text-primary text-glow">Every incident, contained.</span>
          </h1>
          <p className="mt-4 max-w-md text-sm leading-relaxed text-muted-foreground">
            GADIEL SOC unifies alert triage, incident response, and AI-assisted investigation into a single
            operations console for your security team.
          </p>

          <div className="mt-8 grid max-w-md grid-cols-3 gap-3">
            <Stat label="Open incidents" value="6" icon={Activity} />
            <Stat label="Sources online" value="4/4" icon={Radio} />
            <Stat label="Avg. respond" value="14m" icon={ArrowRight} />
          </div>
        </div>

        <div className="relative z-10 space-y-1.5 border-t border-border pt-4">
          {alerts.slice(0, 3).map((a) => (
            <div key={a.id} className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
              <span className={cn("h-1.5 w-1.5 rounded-full", dotColor[a.severity])} />
              <span className="text-foreground/70">{a.id}</span>
              <span className="truncate">{a.title}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Form panel */}
      <div className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2 lg:hidden">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary/10 text-primary">
              <ShieldHalf className="h-4.5 w-4.5" />
            </div>
            <span className="font-mono text-base font-semibold tracking-wide text-foreground">GADIEL SOC</span>
          </div>

          <h2 className="text-xl font-semibold text-foreground">Sign in to the console</h2>
          <p className="mt-1 text-sm text-muted-foreground">Use your analyst credentials to access live operations.</p>

          {error && (
            <div
              className={cn(
                "mt-4 flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-sm",
                isUnverified
                  ? "border-primary/30 bg-primary/10 text-primary"
                  : "border-critical/30 bg-critical/10 text-critical"
              )}
            >
              {isUnverified ? (
                <MailCheck className="mt-0.5 h-4 w-4 shrink-0" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              )}
              <span className="leading-relaxed">{error.message}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="email">Work email</Label>
              <div className="relative">
                <Mail className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="email"
                  type="email"
                  placeholder="analyst@corp.example"
                  className="pl-8"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                  required
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="password">Password</Label>
                <button
  type="button"
  className="text-[11px] text-primary hover:underline"
  onClick={async () => {
    if (!email) {
      alert("Please enter your email first.");
      return;
    }

    try {
      await resetPassword(email);
      alert("Password reset email sent.");
    } catch (error) {
      console.error(error);
      alert("Failed to send reset email.");
    }
  }}
>
  Forgot password?
</button>
              </div>
              <div className="relative">
                <Lock className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="password"
                  type="password"
                  placeholder="••••••••••"
                  className="pl-8"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
            </div>

            <Button type="submit" className="w-full" disabled={loading}>
              {loading ? "Verifying…" : "Sign in"}
              {!loading && <ArrowRight className="h-4 w-4" />}
            </Button>

<div className="relative my-4">
  <div className="absolute inset-0 flex items-center">
    <span className="w-full border-t border-border" />
  </div>
  <div className="relative flex justify-center text-xs uppercase">
    <span className="bg-card px-2 text-muted-foreground">
      Or continue with
    </span>
  </div>
</div>

<Button
  type="button"
  variant="outline"
  className="w-full"
  onClick={async () => {
    try {
      setLoading(true);
      setError(null);

      await loginWithGoogle();

      router.push("/dashboard");
    } catch (err) {
      setError(
        err instanceof AuthError
          ? err
          : new AuthError(
              "auth/unknown",
              "Google sign-in failed. Please try again."
            )
      );
    } finally {
      setLoading(false);
    }
  }}
>
  Continue with Google
</Button>
          </form>

          <p className="mt-6 text-center text-[11px] text-muted-foreground">
            Don&apos;t have an account?{" "}
            <Link href="/signup" className="text-primary hover:underline">
              Create one
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

function Stat({ label, value, icon: Icon }: { label: string; value: string; icon: React.ElementType }) {
  return (
    <div className="rounded-md border border-border bg-elevated/50 p-2.5">
      <Icon className="h-3.5 w-3.5 text-primary" />
      <div className="mt-1.5 font-mono text-sm font-semibold text-foreground">{value}</div>
      <div className="text-[10px] text-muted-foreground">{label}</div>
    </div>
  );
}
