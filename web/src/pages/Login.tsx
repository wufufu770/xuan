/** 登录页：左侧版权页式的品牌栏，右侧表单。没有轮播、没有装饰图。 */
import * as React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../app/auth";
import { Seal } from "../app/Seal";
import { Button, Field, Input } from "../ui";
import { errorMessage } from "../lib/api";

export default function Login() {
  const { signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  const from = (location.state as { from?: { pathname?: string; search?: string } } | null)?.from;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!username.trim() || !password) {
      setError("请输入用户名和密码");
      return;
    }
    setLoading(true);
    setError("");
    try {
      await signIn(username.trim(), password);
      navigate(from?.pathname ? `${from.pathname}${from.search ?? ""}` : "/dashboard", { replace: true });
    } catch (err) {
      setError(errorMessage(err, "登录失败"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="login">
      <aside className="login__colophon">
        <div className="login__brand">
          <Seal size={48} />
          <div>
            <div className="login__name">玄览</div>
            <div className="login__latin">XUANLAN</div>
          </div>
        </div>
        <div className="login__body">
          <p className="login__lede">资产侦察与风险管理平台</p>
          <p className="login__sub">
            测绘引擎、域名解析、端口与服务识别、企业线索收拢到同一条任务流水线；资产按分组沉淀，变化按周期留痕。
          </p>
        </div>
        <dl className="login__meta">
          <dt>版本</dt>
          <dd>{__APP_VERSION__}</dd>
          <dt>形态</dt>
          <dd>私有部署</dd>
        </dl>
      </aside>

      <section className="login__pane">
        <form className="login__form" onSubmit={submit} noValidate>
          <h1 className="login__title">登录</h1>
          <Field label="用户名" htmlFor="login-user">
            <Input
              id="login-user"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
              autoFocus
              spellCheck={false}
            />
          </Field>
          <Field label="密码" htmlFor="login-pass" error={error || undefined}>
            <Input
              id="login-pass"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
            />
          </Field>
          <Button variant="primary" type="submit" loading={loading} className="login__submit">
            进入控制台
          </Button>
          <span className="login__foot">账号由管理员分配；首次登录后请及时修改初始密码。</span>
        </form>
      </section>
    </main>
  );
}
