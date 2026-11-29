// Every Google Workspace check module, in the order they run. Adding one: write it
// with defineChecks (./define.ts), list it here, and add a failing case to
// test/googleworkspace-cases.ts.

import security from "./security.ts";
import users from "./users.ts";
import groups from "./groups.ts";
import gmail from "./gmail.ts";
import drive from "./drive.ts";
import collaboration from "./collaboration.ts";
import apps from "./apps.ts";
import type { CheckModule } from "../../../core/checks/define.ts";

export const WORKSPACE_MODULES = [security, users, groups, gmail, drive, collaboration, apps] as const;

type IdsOf<M> = M extends CheckModule<infer Id, infer _C, infer _S> ? Id : never;
export type WorkspaceCheckId = IdsOf<(typeof WORKSPACE_MODULES)[number]>;
