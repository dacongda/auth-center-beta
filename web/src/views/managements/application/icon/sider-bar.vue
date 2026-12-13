<script lang="ts" setup>
/** 侧边栏配色预览图（随应用主题色变化） */
withDefaults(defineProps<{ color?: string }>(), { color: '#2563eb' });
</script>

<template>
  <svg
    class="sider-bar-preview"
    fill="none"
    height="66"
    width="104"
    xmlns="http://www.w3.org/2000/svg"
  >
    <rect fill="currentColor" fill-opacity="0.02" height="66" rx="4" width="104" />
    <path
      d="m-3.37838,3.61916a4.4919,4.02457 0 0 1 4.4919,-4.02457l26.35848,0l0,66.40541l-26.35848,0a4.4919,4.02457 0 0 1 -4.4919,-4.02457l0,-58.35627z"
      :fill="color"
    />
    <rect fill="#e5e5e5" height="2.789" rx="1.395" width="17.66" x="4.906" y="23.884" />
    <rect fill="#ffffff" height="9.706" rx="2" width="9.811" x="8.83" y="5.881" />
    <rect fill="#ffffff" height="2.789" rx="1.395" width="17.66" x="4.906" y="35.833" />
    <rect fill="#ffffff" height="2.789" rx="1.395" width="17.66" x="4.906" y="44.992" />
    <rect fill="#ffffff" height="2.789" rx="1.395" width="17.66" x="4.906" y="55.546" />
    <rect
      fill="currentColor"
      fill-opacity="0.08"
      height="9.07027"
      rx="2"
      width="73.53879"
      x="28.97986"
      y="1.42876"
    />
    <rect fill="#b2b2b2" height="4.4" rx="1" width="3.925" x="32.039" y="3.89903" />
    <rect fill="#b2b2b2" height="4.4" rx="1" width="3.925" x="80.75054" y="3.62876" />
    <rect fill="#b2b2b2" height="4.4" rx="1" width="3.925" x="87.58249" y="3.49362" />
    <rect fill="#b2b2b2" height="4.4" rx="1" width="3.925" x="94.6847" y="3.62876" />
    <rect
      fill="currentColor"
      fill-opacity="0.08"
      height="21.51892"
      rx="2"
      width="45.63141"
      x="56.05157"
      y="14.613"
    />
    <rect
      fill="currentColor"
      fill-opacity="0.08"
      height="20.97838"
      rx="2"
      width="22.82978"
      x="29.38527"
      y="14.613"
    />
    <rect
      fill="currentColor"
      fill-opacity="0.08"
      height="21.65405"
      rx="2"
      width="72.45771"
      x="28.97986"
      y="39.48203"
    />
  </svg>
</template>

<style lang="scss" scoped>
.sider-bar-preview {
  display: block;
  color: var(--app-text);
}
</style>
