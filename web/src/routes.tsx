// Every page in one table: the sidebar, breadcrumbs and router all read it.

import { lazy, type ComponentType } from "react";
import type { ProviderId } from "../../src/shared/providers.ts";
import type { Permission } from "../../src/shared/roles.ts";
import {
  ArrowsClockwiseIcon,
  BroadcastIcon,
  MapPinIcon,
  BuildingsIcon,
  ClipboardTextIcon,
  ClockCounterClockwiseIcon,
  CubeIcon,
  CubeFocusIcon,
  GaugeIcon,
  GearIcon,
  GitBranchIcon,
  PackageIcon,
  SealCheckIcon,
  ShareNetworkIcon,
  AddressBookIcon,
  GlobeIcon,
  GraphIcon,
  ListChecksIcon,
  StackIcon,
  ShieldWarningIcon,
  UsersIcon,
  WalletIcon,
} from "@phosphor-icons/react";

/**
 * The sidebar's sections, in order. Posture is what's wrong and what's being done about it, for every platform.
 * Inventory is what each platform has (one page per platform). Insights are what a platform reports besides
 * its configuration. Manage is Keelson itself: what it scans, with which checks, when, and who can sign in.
 */
export type NavGroup = "Posture" | "Inventory" | "Insights" | "Manage";
export const NAV_GROUPS: NavGroup[] = ["Posture", "Inventory", "Insights", "Manage"];

export interface RouteDef {
  /** A path, or a pattern with `:param` segments. */
  path: string;
  label: string;
  group: NavGroup;
  icon: typeof GaugeIcon;
  page: ComponentType<{ params: Record<string, string> }>;
  /** Hidden from the sidebar (detail pages). */
  hidden?: boolean;
  /** The page applies to every account, so the header doesn't offer a scope. */
  global?: boolean;
  /** The sidebar item to highlight, when it isn't this route. */
  parent?: string;
  /** Only for these providers: hidden from the sidebar when no account in view is on one of them, and marked with their icon. */
  providers?: ProviderId[];
  /** Only for roles with this permission: hidden from the sidebar for everyone else. */
  permission?: Permission;
  /** Works before any account is connected, though it isn't `global`. */
  withoutAccounts?: boolean;
}

// Pages load on demand so the first paint doesn't wait for the chart library.
const page = <K extends string>(load: () => Promise<Record<K, ComponentType<{ params: Record<string, string> }>>>, name: K) =>
  lazy(() => load().then((m) => ({ default: m[name] })));

export const ROUTES: RouteDef[] = [
  { path: "/", label: "Overview", group: "Posture", icon: GaugeIcon, page: page(() => import("./pages/Overview.tsx"), "OverviewPage") },
  { path: "/findings", label: "Findings", group: "Posture", icon: ShieldWarningIcon, page: page(() => import("./pages/Findings.tsx"), "FindingsPage") },
  {
    path: "/findings/:fp",
    label: "Finding",
    group: "Posture",
    icon: ShieldWarningIcon,
    hidden: true,
    parent: "/findings",
    page: page(() => import("./pages/Finding.tsx"), "FindingPage"),
  },
  {
    path: "/map",
    label: "Map",
    group: "Posture",
    icon: GraphIcon,
    page: page(() => import("./pages/Map.tsx"), "MapPage"),
  },
  { path: "/triaged", label: "Triaged", group: "Posture", icon: ClipboardTextIcon, page: page(() => import("./pages/Triaged.tsx"), "TriagedPage") },
  {
    path: "/compliance",
    label: "Compliance",
    group: "Posture",
    icon: SealCheckIcon,
    page: page(() => import("./pages/Compliance.tsx"), "CompliancePage"),
  },
  {
    path: "/zones",
    label: "Zones",
    group: "Inventory",
    icon: GlobeIcon,
    providers: ["cloudflare"],
    page: page(() => import("./pages/Zones.tsx"), "ZonesPage"),
  },
  {
    path: "/projects",
    label: "Projects",
    group: "Inventory",
    icon: StackIcon,
    providers: ["vercel"],
    page: page(() => import("./pages/Projects.tsx"), "ProjectsPage"),
  },
  {
    path: "/regions",
    label: "Regions",
    group: "Inventory",
    icon: MapPinIcon,
    providers: ["aws"],
    page: page(() => import("./pages/Regions.tsx"), "RegionsPage"),
  },
  {
    path: "/resources",
    label: "Resources",
    group: "Inventory",
    icon: CubeIcon,
    providers: ["aws", "alibaba", "gcp", "googleworkspace"],
    page: page(() => import("./pages/Resources.tsx"), "ResourcesPage"),
  },
  {
    path: "/repositories",
    label: "Repositories",
    group: "Inventory",
    icon: GitBranchIcon,
    providers: ["github", "gitlab", "gitea"],
    page: page(() => import("./pages/Repositories.tsx"), "RepositoriesPage"),
  },
  {
    path: "/dependencies",
    label: "Dependencies",
    group: "Inventory",
    icon: PackageIcon,
    providers: ["github", "gitlab", "gitea"],
    page: page(() => import("./pages/Dependencies.tsx"), "DependenciesPage"),
  },
  {
    path: "/images",
    label: "Images",
    group: "Inventory",
    icon: CubeFocusIcon,
    providers: ["aws", "alibaba", "gcp", "github", "gitlab"],
    page: page(() => import("./pages/Images.tsx"), "ImagesPage"),
  },
  {
    path: "/images/view",
    label: "Image",
    group: "Inventory",
    icon: CubeFocusIcon,
    hidden: true,
    parent: "/images",
    providers: ["aws", "alibaba", "gcp", "github", "gitlab"],
    page: page(() => import("./pages/Image.tsx"), "ImagePage"),
  },
  {
    path: "/repositories/:account/:repo",
    label: "Repository",
    group: "Inventory",
    icon: GitBranchIcon,
    hidden: true,
    parent: "/repositories",
    providers: ["github", "gitlab", "gitea"],
    page: page(() => import("./pages/Repository.tsx"), "RepositoryPage"),
  },
  {
    path: "/surface",
    label: "Attack surface",
    group: "Inventory",
    icon: BroadcastIcon,
    // Shown for every platform, unlike other inventory pages: before Sonar watches an entity, the page is how it's found.
    page: page(() => import("./pages/Surface.tsx"), "SurfacePage"),
  },
  {
    path: "/activity",
    label: "Activity",
    group: "Insights",
    icon: ClockCounterClockwiseIcon,
    providers: ["cloudflare"],
    page: page(() => import("./pages/Activity.tsx"), "ActivityPage"),
  },
  {
    path: "/value",
    label: "Value",
    group: "Insights",
    icon: WalletIcon,
    providers: ["cloudflare"],
    page: page(() => import("./pages/Value.tsx"), "ValuePage"),
  },
  {
    path: "/accounts",
    label: "Accounts",
    group: "Manage",
    icon: BuildingsIcon,
    global: true,
    page: page(() => import("./pages/Accounts.tsx"), "AccountsPage"),
  },
  {
    path: "/accounts/add",
    label: "Add accounts",
    group: "Manage",
    icon: BuildingsIcon,
    hidden: true,
    global: true,
    parent: "/accounts",
    permission: "accounts",
    page: page(() => import("./pages/AddAccounts.tsx"), "AddAccountsPage"),
  },
  {
    path: "/accounts/add/:platform",
    label: "Add accounts",
    group: "Manage",
    icon: BuildingsIcon,
    hidden: true,
    global: true,
    parent: "/accounts",
    permission: "accounts",
    page: page(() => import("./pages/AddAccounts.tsx"), "AddPlatformPage"),
  },
  {
    path: "/checks",
    label: "Checks",
    group: "Manage",
    icon: ListChecksIcon,
    withoutAccounts: true,
    page: page(() => import("./pages/Checks.tsx"), "ChecksPage"),
  },
  { path: "/scans", label: "Scans", group: "Manage", icon: ArrowsClockwiseIcon, page: page(() => import("./pages/Scans.tsx"), "ScansPage") },
  {
    path: "/networks",
    label: "Networks",
    group: "Manage",
    icon: ShareNetworkIcon,
    global: true,
    permission: "networks",
    page: page(() => import("./pages/Networks.tsx"), "NetworksPage"),
  },
  {
    path: "/addresses",
    label: "Known addresses",
    group: "Manage",
    icon: AddressBookIcon,
    global: true,
    withoutAccounts: true,
    page: page(() => import("./pages/Addresses.tsx"), "AddressesPage"),
  },
  {
    path: "/users",
    label: "Users",
    group: "Manage",
    icon: UsersIcon,
    global: true,
    permission: "users",
    page: page(() => import("./pages/Users.tsx"), "UsersPage"),
  },
  { path: "/settings", label: "Settings", group: "Manage", icon: GearIcon, global: true, page: page(() => import("./pages/Settings.tsx"), "SettingsPage") },
];

export const ReportPage = page(() => import("./pages/Report.tsx"), "ReportPage");

/**
 * Whether a page is offered (the sidebar, the search across the app): not a detail page, one the role may open, and,
 * when it is for some platforms only, with an account on one of them in view.
 */
export const routeShown = (r: RouteDef, inView: Set<ProviderId>, can: (p: Permission) => boolean): boolean =>
  !r.hidden && (!r.permission || can(r.permission)) && (!r.providers || r.providers.some((p) => inView.has(p)));

/** The route for a path and its `:param` values. */
export function matchRoute(path: string): { route: RouteDef; params: Record<string, string> } | null {
  const parts = path.replace(/\/+$/, "").split("/");
  for (const route of ROUTES) {
    const pat = route.path.replace(/\/+$/, "").split("/");
    if (pat.length !== parts.length) continue;
    const params: Record<string, string> = {};
    if (pat.every((p, i) => (p.startsWith(":") ? (params[p.slice(1)] = decodeURIComponent(parts[i])) : p === parts[i]))) return { route, params };
  }
  return null;
}
