import { readonly, ref } from 'vue';

/**
 * 顶部进度条：路由切换时给出即时反馈。
 * 用 20 行自实现替代 nprogress 依赖，行为足够（起步 + 缓慢爬升 + 收尾）。
 */
const percent = ref(0);
const visible = ref(false);
let timer: number | undefined;
let hideTimer: number | undefined;

function clearTimers() {
  if (timer !== undefined) window.clearInterval(timer);
  if (hideTimer !== undefined) window.clearTimeout(hideTimer);
  timer = undefined;
  hideTimer = undefined;
}

export function startProgress() {
  clearTimers();
  visible.value = true;
  percent.value = 8;

  timer = window.setInterval(() => {
    if (percent.value < 90) {
      percent.value += Math.max(0.6, (90 - percent.value) / 14);
    }
  }, 120);
}

export function stopProgress() {
  if (timer !== undefined) window.clearInterval(timer);
  timer = undefined;

  percent.value = 100;
  hideTimer = window.setTimeout(() => {
    visible.value = false;
    percent.value = 0;
  }, 220);
}

export function useProgress() {
  return {
    percent: readonly(percent),
    visible: readonly(visible),
  };
}
