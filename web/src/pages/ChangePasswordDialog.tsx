/** 修改密码对话框（顶栏账户菜单入口）。 */
import * as React from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { Button, Field, Input } from "../ui";
import { http } from "../lib/api";
import { useAction } from "../lib/query";

export function ChangePasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [oldPassword, setOldPassword] = React.useState("");
  const [next, setNext] = React.useState("");
  const [check, setCheck] = React.useState("");
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (open) {
      setOldPassword("");
      setNext("");
      setCheck("");
      setError("");
    }
  }, [open]);

  const action = useAction(
    () => http.post("/api/user/change_pass", { old_password: oldPassword, new_password: next, check_password: check }),
    { success: "密码已修改", error: "修改失败", onSuccess: () => onOpenChange(false) },
  );

  function submit(event?: React.FormEvent) {
    event?.preventDefault();
    if (action.loading) return;
    if (!oldPassword || !next) {
      setError("请填写完整");
      return;
    }
    if (next.length < 6) {
      setError("新密码至少 6 位");
      return;
    }
    if (next !== check) {
      setError("两次输入的新密码不一致");
      return;
    }
    setError("");
    // 失败提示由 useAction 统一弹出，这里只需吞掉 rejection
    action.run().catch(() => undefined);
  }

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="xl-overlay" />
        <DialogPrimitive.Content className="xl-dialog" aria-describedby={undefined}>
          <DialogPrimitive.Title className="xl-dialog__title">修改密码</DialogPrimitive.Title>
          <form className="pw-form" onSubmit={submit}>
            <Field label="当前密码">
              <Input type="password" value={oldPassword} onChange={(event) => setOldPassword(event.target.value)} autoComplete="current-password" autoFocus />
            </Field>
            <Field label="新密码" hint="至少 6 位">
              <Input type="password" value={next} onChange={(event) => setNext(event.target.value)} autoComplete="new-password" />
            </Field>
            <Field label="确认新密码" error={error || undefined}>
              <Input type="password" value={check} onChange={(event) => setCheck(event.target.value)} autoComplete="new-password" />
            </Field>
            <div className="xl-dialog__actions">
              <DialogPrimitive.Close asChild>
                <Button variant="ghost">取消</Button>
              </DialogPrimitive.Close>
              <Button variant="primary" type="submit" loading={action.loading}>
                保存
              </Button>
            </div>
          </form>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
