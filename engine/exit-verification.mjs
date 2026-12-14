import { GuardConfigError } from "./config-store.mjs";
import { isSnapshotOnlySource, SetupError } from "./proxy-selection.mjs";

export function hasExitAnchor(exitPolicy) {
  return Boolean(exitPolicy?.expectedIp || exitPolicy?.expectedCountry);
}

/**
 * Preserves anti-drift defaults while allowing explicit, confirmed rebinding of
 * a static exit anchor when switching exit nodes/sources.
 */
export function prepareStaticAnchorMigration(previousConfig, patch, { isSetup = false, rebindAnchor = false } = {}) {
  const inputPatch = patch && typeof patch === "object" && !Array.isArray(patch) ? patch : {};
  const nextSource = Object.hasOwn(inputPatch, "proxySourceApp") && typeof inputPatch.proxySourceApp === "string"
    ? inputPatch.proxySourceApp.trim().toLowerCase()
    : previousConfig.proxySourceApp;
  const nextNode = Object.hasOwn(inputPatch, "residentialNodeName") && typeof inputPatch.residentialNodeName === "string"
    ? inputPatch.residentialNodeName.trim()
    : previousConfig.residentialNodeName;
  const nextSingle = Object.hasOwn(inputPatch, "singleProxy") && typeof inputPatch.singleProxy === "boolean"
    ? inputPatch.singleProxy
    : previousConfig.singleProxy;
  const nextUseIsolated = Object.hasOwn(inputPatch, "useIsolatedCore") && typeof inputPatch.useIsolatedCore === "boolean"
    ? inputPatch.useIsolatedCore
    : previousConfig.useIsolatedCore;

  const sourceChanged = nextSource !== previousConfig.proxySourceApp;
  const nodeChanged = nextNode !== previousConfig.residentialNodeName;
  const singleChanged = nextSingle !== previousConfig.singleProxy;
  const modeChanged = nextUseIsolated !== previousConfig.useIsolatedCore;
  const changingExit = Boolean(nextNode) && (
    sourceChanged || nodeChanged || singleChanged || modeChanged || (isSetup && isSnapshotOnlySource(nextSource))
  );

  const patchPolicy = inputPatch.exitPolicy && typeof inputPatch.exitPolicy === "object" && !Array.isArray(inputPatch.exitPolicy)
    ? inputPatch.exitPolicy
    : null;
  const nextExitMode = patchPolicy && Object.hasOwn(patchPolicy, "mode")
    ? patchPolicy.mode
    : previousConfig.exitPolicy?.mode;
  const explicitAnchor = Boolean(
    patchPolicy && (Object.hasOwn(patchPolicy, "expectedIp") || Object.hasOwn(patchPolicy, "expectedCountry"))
  );

  if (!changingExit || nextExitMode !== "static" || !hasExitAnchor(previousConfig.exitPolicy) || explicitAnchor) {
    return { patch: inputPatch, needsRebind: false };
  }

  if (rebindAnchor !== true) {
    throw new GuardConfigError(
      "更换静态出口前请先确认重新锚定新出口 IP 与国家（当前已锁定原静态锚点）",
      409,
      "anchor_rebind_required"
    );
  }

  return {
    patch: {
      ...inputPatch,
      exitPolicy: {
        ...(patchPolicy || {}),
        mode: "static",
        expectedIp: "",
        expectedCountry: ""
      }
    },
    needsRebind: true
  };
}

/**
 * Verifies a running candidate core exit BEFORE persisting the snapshot or config.
 * Distinguishes paused_pending, ready, and verification failure.
 */
export async function verifyCandidateExit({
  candidate,
  getProxyCredentials,
  crossVerify,
  probeExit,
  evaluateExitPolicy,
  forceCross = false,
  isSetup = false
}) {
  if (candidate.manualPaused && !isSetup) {
    return {
      ok: true,
      status: "paused_pending",
      verified: false,
      obs: null,
      cross: null,
      verdict: null
    };
  }

  const policy = candidate.exitPolicy;
  const needsCross = forceCross || (policy.mode === "static" && !policy.expectedIp);
  const proxyOpts = getProxyCredentials();

  if (needsCross) {
    const cross = await crossVerify(proxyOpts);
    if (!cross?.ok || cross.consistent !== true) {
      const reason = cross?.reason || cross?.error || "双源出口交叉验证未通过";
      const msg = isSetup ? "出口验证未通过，请检查节点和出口策略" : `候选出口双源验证失败，已保留原配置：${reason}`;
      throw isSetup ? new SetupError(msg) : new GuardConfigError(msg, cross?.ok ? 409 : 502, "exit_verify_failed");
    }
    const checkPolicy = policy.mode === "static" && !policy.expectedIp
      ? { ...policy, mode: "dynamic" }
      : policy;
    const verdict = evaluateExitPolicy(checkPolicy, cross);
    if (verdict.state !== "passed") {
      const msg = isSetup
        ? `出口验证未通过：${verdict.reason}`
        : `候选出口未通过策略校验，已保留原配置：${verdict.reason}`;
      throw isSetup ? new SetupError(msg) : new GuardConfigError(msg, 409, "exit_policy_failed");
    }
    if (policy.mode === "static" && !policy.expectedIp) {
      candidate.exitPolicy = {
        ...policy,
        expectedIp: cross.ip,
        expectedCountry: policy.expectedCountry || cross.country
      };
    }
    const finalVerdict = evaluateExitPolicy(candidate.exitPolicy, cross);
    return {
      ok: true,
      status: candidate.manualPaused ? "paused_pending" : "ready",
      verified: true,
      obs: cross,
      cross,
      verdict: finalVerdict
    };
  }

  const obs = await probeExit(proxyOpts);
  if (!obs?.ok) {
    const reason = obs?.error || "出口探测失败";
    throw new GuardConfigError(`出口探测失败，已保留原配置：${reason}`, 502, "exit_verify_failed");
  }
  const verdict = evaluateExitPolicy(policy, obs);
  if (verdict.state !== "passed") {
    throw new GuardConfigError(`候选出口未通过策略校验，已保留原配置：${verdict.reason}`, 409, "exit_policy_failed");
  }
  return {
    ok: true,
    status: "ready",
    verified: true,
    obs,
    cross: null,
    verdict
  };
}

/**
 * Syncs snapshot from the configured source, verifies the candidate exit before saving
 * nodes.json, and rolls back core + snapshot + runtime config on any error.
 */
export async function syncSnapshotWithVerification({ core, config, verifyExit }) {
  const previous = core.captureConfigChange();
  let exitCheck = null;
  try {
    await core.syncFromClashAndRestart(undefined, {
      verifyExit: async () => {
        exitCheck = await verifyExit();
      }
    });
    return exitCheck || { ok: true, status: config.manualPaused ? "paused_pending" : "ready", verified: false, obs: null, cross: null, verdict: null };
  } catch (error) {
    try {
      await core.restoreConfigChange(previous, config);
    } catch {
      throw new GuardConfigError(
        "快照同步失败，且未能恢复旧代理核心，请检查核心后重试。",
        503,
        "config_rollback_failed"
      );
    }
    throw error;
  }
}
