import { createRouter, createWebHashHistory, type RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('../views/LoginView.vue'),
    meta: { public: true, title: '登录' },
  },
  {
    path: '/',
    component: () => import('../layouts/MainLayout.vue'),
    children: [
      {
        path: '',
        name: 'dashboard',
        component: () => import('../views/DashboardView.vue'),
        meta: { title: '首页' },
      },
      {
        path: 'terminal',
        name: 'terminal',
        component: () => import('../views/TerminalView.vue'),
        meta: { title: '终端' },
      },
      {
        path: 'tasks',
        name: 'tasks',
        component: () => import('../views/TaskCenterView.vue'),
        meta: { title: '后台任务' },
      },
    ],
  },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

// Hash 路由：深层刷新不会触发服务器路径解析，静态资源相对路径在任何入口前缀下都成立。
export const router = createRouter({
  history: createWebHashHistory(),
  routes,
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  await auth.init()
  if (to.meta.public) {
    if (auth.loggedIn) return { path: '/' }
    return true
  }
  if (!auth.loggedIn) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  return true
})

router.afterEach((to) => {
  const auth = useAuthStore()
  const title = (to.meta.title as string) || ''
  document.title = title ? `${title} · ${auth.panelName}` : auth.panelName
})