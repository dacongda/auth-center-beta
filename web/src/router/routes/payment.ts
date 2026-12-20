import type { RouteRecordRaw } from 'vue-router';

/** 用户侧支付页面：独立公开布局，不经过管理端守卫与主布局。 */
export const payRoutes: RouteRecordRaw[] = [
  {
    component: () => import('@/layouts/PayLayout.vue'),
    meta: { hideInMenu: true, ignoreAccess: true },
    path: '/pay',
    children: [
      {
        component: () => import('@/views/pay/products.vue'),
        meta: { ignoreAccess: true, title: 'pay.productsTitle' },
        name: 'PayProducts',
        path: 'products',
      },
      {
        component: () => import('@/views/pay/product.vue'),
        meta: { ignoreAccess: true, title: 'pay.productDetailTitle' },
        name: 'PayProduct',
        path: 'product/:publicId',
      },
      {
        component: () => import('@/views/pay/checkout.vue'),
        meta: { ignoreAccess: true, title: 'pay.checkoutTitle' },
        name: 'PayCheckout',
        path: 'checkout',
      },
      {
        component: () => import('@/views/pay/result.vue'),
        meta: { ignoreAccess: true, title: 'pay.resultTitle' },
        name: 'PayResult',
        path: 'result',
      },
    ],
  },
];
