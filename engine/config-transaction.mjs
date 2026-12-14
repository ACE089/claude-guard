import { GuardConfigError } from "./config-store.mjs";

export function createConfigQueue() {
  let pending = Promise.resolve();
  return (operation) => {
    const result = pending.then(operation);
    pending = result.catch(() => {});
    return result;
  };
}

export async function applyConfigTransaction(store, candidate, { apply, rollback }) {
  try {
    await apply();
    return store.commit(candidate);
  } catch (error) {
    try {
      await rollback();
    } catch {
      throw new GuardConfigError(
        "配置更新失败，旧配置已保留，但代理核心未能恢复。请检查核心或重启 ClaudeGuard。",
        503,
        "config_rollback_failed"
      );
    }
    if (error instanceof GuardConfigError) throw error;
    throw new GuardConfigError(
      `代理配置未能生效，已保留原配置：${error.message}`,
      409,
      "config_apply_failed"
    );
  }
}
