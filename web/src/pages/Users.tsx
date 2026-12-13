/** 用户与角色：仅管理员。角色决定只读/可写权限，禁用会吊销在线会话与 API 令牌。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Plus, RefreshCw } from "lucide-react";
import {
  Button,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  Select,
  StatusDot,
  Switch,
  Table,
  Tag,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { ROLE_LABEL, useAuth, type Role } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction, useInvalidate } from "../lib/query";
import { fmtDate } from "../lib/format";

interface UserRow {
  username: string;
  role: string;
  disabled: boolean;
  create_date: string;
}

function UsersPage() {
  useShellTitle("用户与角色");
  const { user: currentUser } = useAuth();
  const invalidate = useInvalidate();
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState({ username: "", password: "", role: "operator" as Role });

  const list = useQuery({
    queryKey: ["user-list"],
    queryFn: ({ signal }) => http.get<{ items: UserRow[] } | null>("/api/user/list/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const rows = React.useMemo(() => list.data?.items ?? [], [list.data]);

  const refresh = React.useCallback(() => {
    void list.refetch();
    void invalidate();
  }, [list, invalidate]);

  const create = useAction(async () => {
    return await http.post("/api/user/add/", {
      username: form.username.trim(),
      password: form.password,
      role: form.role,
    });
  }, {
    success: "用户已创建",
    error: "创建失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm({ username: "", password: "", role: "operator" });
      refresh();
    },
  });

  const setRole = useAction(
    (vars: { username: string; role: Role }) => http.post("/api/user/set_role/", vars),
    { success: (_r, vars) => `已把 ${vars.username} 的角色改为${ROLE_LABEL[vars.role]}`, error: "修改失败", onSuccess: refresh },
  );
  const setDisabled = useAction(
    (vars: { username: string; disabled: boolean }) => http.post("/api/user/disable/", vars),
    {
      success: (_r, vars) => (vars.disabled ? `已禁用 ${vars.username}，其会话与 API 令牌一并吊销` : `已启用 ${vars.username}`),
      error: "操作失败",
      onSuccess: refresh,
    },
  );

  const columns: Column<UserRow>[] = [
    {
      key: "username",
      title: "用户名",
      render: (row) => (
        <span className="xl-cell-main">
          {row.username}
          {row.username === currentUser?.username && <Tag>当前账号</Tag>}
        </span>
      ),
    },
    {
      key: "role",
      title: "角色",
      render: (row) =>
        row.username === currentUser?.username ? (
          <span className="u-dim">{ROLE_LABEL[row.role] ?? row.role}</span>
        ) : (
          <Select
            small
            auto
            value={row.role}
            aria-label={`修改 ${row.username} 的角色`}
            onChange={(event) => setRole.run({ username: row.username, role: event.target.value as Role })}
          >
            {(Object.keys(ROLE_LABEL) as Role[]).map((role) => (
              <option key={role} value={role}>
                {ROLE_LABEL[role]}
              </option>
            ))}
          </Select>
        ),
    },
    {
      key: "disabled",
      title: "状态",
      render: (row) =>
        row.username === currentUser?.username ? (
          <StatusDot tone="jade">启用中</StatusDot>
        ) : (
          <Switch
            checked={!row.disabled}
            aria-label={`启用或禁用 ${row.username}`}
            onCheckedChange={(checked) => setDisabled.run({ username: row.username, disabled: !checked })}
          />
        ),
    },
    {
      key: "create_date",
      title: "创建时间",
      mono: true,
      render: (row) => <span className="u-dim">{fmtDate(row.create_date)}</span>,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="用户与角色"
        sub="管理员可写全部功能，操作员可下发任务，审计员只读。禁用即吊销会话与 API 令牌。"
        actions={
          <>
            <Button icon aria-label="刷新" onClick={refresh}>
              <RefreshCw size={14} />
            </Button>
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} /> 新建用户
            </Button>
          </>
        }
      />

      <div className="panel">
        <Table<UserRow>
          columns={columns}
          rows={rows}
          rowKey={(row) => row.username}
          loading={list.isPending}
          error={list.error ? errorMessage(list.error, "用户列表加载失败") : null}
          onRetry={refresh}
          empty={<Empty>还没有其他用户</Empty>}
        />
      </div>

      <Drawer
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setForm({ username: "", password: "", role: "operator" });
        }}
        title="新建用户"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={!form.username.trim() || form.password.length < 8}
              onClick={() => create.run()}
            >
              创建
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="用户名" required>
            <Input value={form.username} onChange={(event) => setForm({ ...form, username: event.target.value })} />
          </Field>
          <Field label="初始密码" required hint="至少 8 位，用户首次登录后可自行修改">
            <Input
              type="password"
              value={form.password}
              onChange={(event) => setForm({ ...form, password: event.target.value })}
            />
          </Field>
          <Field label="角色">
            <Select value={form.role} onChange={(event) => setForm({ ...form, role: event.target.value as Role })}>
              {(Object.keys(ROLE_LABEL) as Role[]).map((role) => (
                <option key={role} value={role}>
                  {ROLE_LABEL[role]}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </Drawer>
    </div>
  );
}

export default function Users() {
  const { isAdmin } = useAuth();
  if (!isAdmin) {
    return (
      <div className="xl-page">
        <PageHead title="用户与角色" />
        <div className="xl-error">仅管理员可管理用户</div>
      </div>
    );
  }
  return <UsersPage />;
}
