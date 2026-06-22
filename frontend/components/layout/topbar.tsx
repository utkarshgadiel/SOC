"use client";
import { Bell, Menu, Search, LogOut, Settings, UserCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { auth } from "@/lib/firebase";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuLabel,
} from "@/components/ui/dropdown-menu";
import { logout } from "@/lib/auth";

export function Topbar({ onMenuClick, title }: { onMenuClick: () => void; title: string }) {
  const router = useRouter();
  const user = auth.currentUser;

const displayName =
  user?.displayName ||
  user?.email?.split("@")[0] ||
  "User";

const initials = displayName
  .split(" ")
  .map((word) => word[0])
  .join("")
  .slice(0, 2)
  .toUpperCase();

  async function handleSignOut() {
    try {
      await logout();
    } finally {
      router.push("/login");
    }
  }
  return (
    <header className="flex h-14 items-center gap-3 border-b border-border bg-card px-4">
      <Button variant="ghost" size="icon" className="md:hidden" onClick={onMenuClick} aria-label="Open navigation">
        <Menu className="h-5 w-5" />
      </Button>

      <h1 className="hidden text-sm font-semibold text-foreground md:block">{title}</h1>

      <Button variant="ghost" size="icon" className="relative ml-auto" aria-label="Notifications">
        <Bell className="h-4.5 w-4.5" />
        <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-critical" />
      </Button>

      <DropdownMenu>
        <DropdownMenuTrigger className="flex items-center gap-2 rounded-md p-1 pr-2 outline-none hover:bg-elevated focus-visible:ring-2 focus-visible:ring-ring">
          <Avatar className="h-7 w-7">
            <AvatarFallback>{initials}</AvatarFallback>
          </Avatar>
          <span className="hidden text-sm text-foreground sm:inline">
  {displayName}
</span>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuLabel className="flex flex-col">
  <span>{displayName}</span>
  <span className="text-xs text-muted-foreground">
    {user?.email}
  </span>
</DropdownMenuLabel>
          <DropdownMenuSeparator />
          
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={handleSignOut}>
            <LogOut /> Sign out
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </header>
  );
}
