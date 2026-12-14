# mxwaf UI

mxwaf 的管理界面：网关与路由总览、策略配置、事件与放行采集。TypeScript + React + Vite。接口定义见 [management-api.md](../docs/design/management-api.md)。

The mxwaf management UI: Gateways and routes, policies, events and passes. TypeScript, React and Vite. The interface is defined in [management-api.md](../docs/design/management-api.md).

    npm ci          # scripts stay off: see .npmrc
    npm run dev                       # sign-in page; needs a control plane behind /api
    VITE_MXWAF_DEMO=1 npm run dev     # sample data, no control plane, no sign-in
    npm test
    npm run build

状态：网关、路由、策略、规则清单接真实管理接口。事件、统计、证书、IP 组等控制面还没有接口的页面，显示「未实现」；动态防护、身份认证只是占位。登录用账号密码（[ui-accounts.md](../docs/design/ui-accounts.md)），没有会话时控制面只给登录页。开发模式默认也要登录；假数据要显式设 `VITE_MXWAF_DEMO=1`，生产构建不含假数据。

Status: Gateways, routes, policies and the rule inventory use the real management API. Pages the control plane has no API for yet (events, statistics, certificates, IP groups and others) say "not implemented"; dynamic protection and authentication are placeholders. Signing in is with accounts ([ui-accounts.md](../docs/design/ui-accounts.md)); without a session the control plane serves only the sign-in page. Development mode asks for a sign-in too; sample data needs `VITE_MXWAF_DEMO=1` set explicitly, and a production build holds none.
