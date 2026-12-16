/** 路由表。页面按需加载（每个页面一个分包）。 */
import * as React from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { useAuth } from "./auth";
import { LegacyRedirect, Shell } from "./Shell";
import Login from "../pages/Login";

const Dashboard = React.lazy(() => import("../pages/Dashboard"));
const Tasks = React.lazy(() => import("../pages/Tasks"));
const TaskDetail = React.lazy(() => import("../pages/TaskDetail"));
const Policies = React.lazy(() => import("../pages/Policies"));
const Assets = React.lazy(() => import("../pages/Assets"));
const Scopes = React.lazy(() => import("../pages/Scopes"));
const Schedules = React.lazy(() => import("../pages/Schedules"));
const GitHubMonitor = React.lazy(() => import("../pages/GitHubMonitor"));
const Fingerprints = React.lazy(() => import("../pages/Fingerprints"));
const Users = React.lazy(() => import("../pages/Users"));
const Sources = React.lazy(() => import("../pages/Sources"));
const Notify = React.lazy(() => import("../pages/Notify"));
const Sessions = React.lazy(() => import("../pages/Sessions"));
const Agent = React.lazy(() => import("../pages/Agent"));
const Reports = React.lazy(() => import("../pages/Reports"));
const Changes = React.lazy(() => import("../pages/Changes"));
const Enterprise = React.lazy(() => import("../pages/Enterprise"));
const Runtime = React.lazy(() => import("../pages/Runtime"));
const Poc = React.lazy(() => import("../pages/Poc"));
const Settings = React.lazy(() => import("../pages/Settings"));

function Page({ children }: { children: React.ReactNode }) {
  return (
    <React.Suspense fallback={<div className="route-loading xl-spinner" />}>
      {children}
    </React.Suspense>
  );
}

/** 未登录一律去登录页，并记下来处；admin 要求管理员 */
function RequireAuth({ admin = false }: { admin?: boolean }) {
  const { user, isAdmin } = useAuth();
  const location = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: location }} />;
  if (admin && !isAdmin) return <Navigate to="/dashboard" replace />;
  return <Outlet />;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireAuth />}>
        <Route element={<Shell />}>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/admin/*" element={<LegacyRedirect />} />
          <Route path="/dashboard" element={<Page><Dashboard /></Page>} />
          <Route path="/tasks" element={<Page><Tasks /></Page>} />
          <Route path="/tasks/:id" element={<Page><TaskDetail /></Page>} />
          <Route path="/policies" element={<Page><Policies /></Page>} />
          <Route path="/assets" element={<Navigate to="/assets/domain" replace />} />
          <Route path="/assets/:tab" element={<Page><Assets /></Page>} />
          <Route path="/scopes" element={<Page><Scopes /></Page>} />
          <Route path="/schedules" element={<Page><Schedules /></Page>} />
          <Route path="/github" element={<Page><GitHubMonitor /></Page>} />
          <Route path="/fingerprints" element={<Page><Fingerprints /></Page>} />
          <Route path="/users" element={<Page><Users /></Page>} />
          <Route path="/sources" element={<Page><Sources /></Page>} />
          <Route path="/settings" element={<Page><Settings /></Page>} />
          <Route path="/notify" element={<Page><Notify /></Page>} />
          <Route path="/sessions" element={<Page><Sessions /></Page>} />
          <Route path="/agent" element={<Page><Agent /></Page>} />
          <Route path="/reports" element={<Page><Reports /></Page>} />
          <Route path="/changes" element={<Page><Changes /></Page>} />
          <Route path="/enterprise" element={<Page><Enterprise /></Page>} />
          <Route path="/runtime" element={<Page><Runtime /></Page>} />
          <Route path="/poc" element={<Page><Poc /></Page>} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Route>
    </Routes>
  );
}
