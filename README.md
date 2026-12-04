# BANCO KIKE API PLATFORM

Monorepo independiente para el portal de desarrolladores y una API pública de Sandbox. No modifica ni duplica el backend bancario.

## Estado actual

Esta primera entrega proporciona una base ejecutable, enfocada en **Sandbox**:

- Portal Angular para registro, inicio/cierre de sesión, aplicaciones Sandbox y generación de API keys.
- API Express con sesiones en cookie `HttpOnly`, hash de contraseñas mediante scrypt, validación Zod, rate limit, CORS limitado y Swagger UI.
- PostgreSQL/Neon con organizaciones, usuarios, aplicaciones, claves, permisos, dominios, webhooks, métricas y auditoría.
- Aislamiento por organización con PostgreSQL Row-Level Security (RLS).
- Administración inicial para consultar organizaciones y aprobar, rechazar o suspender registros.
- Render Blueprint para la API y configuración Firebase Hosting para el portal.

**No está habilitado para dinero real.** No se implementan autenticación de clientes bancarios, saldo, transferencias, depósitos, OAuth/PKCE, entrega/reintentos de webhooks, verificación de identidad, administración de dominios permitidos, ni widget de usuario final. La API de integración solo ofrece un `ping` de Sandbox. Esas capacidades requieren contratos de integración, autorización y controles del backend bancario central; no deben simularse con credenciales de aplicación.

## Requisitos

- Node.js 24+
- PostgreSQL administrado por Neon
- Firebase CLI para Hosting y cuenta Render para el backend

## Desarrollo local

1. Crear una base de datos en Neon y ejecutar, en orden, `api/migrations/001_initial.sql`, `api/migrations/002_admin_api_access.sql` y `api/migrations/003_admin_user_management.sql` desde una conexión administrativa. La segunda agrega permisos por organización/aplicación y conserva accesos existentes; la tercera agrega el nombre opcional del usuario y auditoría de roles/cuentas.
2. Copiar `api/.env.example` a `api/.env` y configurar `DATABASE_URL`, `SESSION_SECRET` (mínimo 32 caracteres), `PORTAL_ORIGIN`, `API_ORIGIN` y `NODE_ENV`. Para desarrollo local usa `NODE_ENV=development`, `PORTAL_ORIGIN=http://localhost:4200` y `API_ORIGIN=http://localhost:3000`; el API permite esos dos orígenes localhost en modo no productivo. No subir `.env`.
3. Instalar las dependencias del backend y del portal:

   ```sh
   npm install
   npm --prefix portal install
   ```

4. Arrancar la API y el portal en terminales separadas:

   ```sh
   npm run api:dev
   ```

   ```sh
   npm --prefix portal start
   ```

5. Abrir el portal en `http://localhost:4200` y la documentación en `http://localhost:3000/docs`.

El primer registro queda en estado pendiente. Para habilitar la administración de la plataforma, un operador debe verificar la identidad del administrador y asignar `platform_admin` desde un procedimiento administrativo seguro en Neon. No se asigna ese rol durante el registro público. Con la migración RLS aplicada, el operador puede usar una sesión controlada como esta:

```sql
BEGIN;
SET LOCAL app.platform_admin = 'true';
UPDATE users
SET organization_id = NULL, role = 'platform_admin'
WHERE email = 'admin-verificado@bancokike.com';
COMMIT;
```

El cambio de rol solo debe ejecutarse tras comprobar la identidad por un canal independiente y con un usuario de base de datos autorizado.

## Despliegue

- **API:** configurar el servicio web Render desde `render.yaml`; cargar `DATABASE_URL` y aplicar las migraciones 002 y 003 en Neon antes de desplegar el API nuevo. `/health/ready` valida columnas y tabla de auditoría; el servicio no ejecuta DDL automáticamente en producción. Render ofrece una URL `*.onrender.com` sin configurar un dominio propio.
- **Portal:** ejecutar `npm --prefix portal run build` y desplegar `portal/dist/portal/browser` en Firebase Hosting. Firebase proporciona automáticamente una URL `*.web.app`; no hace falta asociar un dominio propio.

## Seguridad / operación

- Las API keys se generan con aleatoriedad criptográfica y solo se almacena SHA-256 de su valor completo. El secreto se entrega al crearlo y el portal permite mostrarlo u ocultarlo mientras dure la sesión actual; no se puede recuperar del servidor después de cerrar sesión o recargar. No ponerlas en JavaScript público, URL, repositorios ni logs.
- Una API key identifica la aplicación; no autentica a personas. Las operaciones bancarias deben usar el flujo de identidad del banco.
- El acceso de Sandbox requiere que la organización esté activa y que el administrador haya habilitado el acceso API tanto para la organización como para la aplicación. Las claves creadas antes de aplicar la migración conservan el acceso de su organización activa y aplicación existente.
- Las API keys son credenciales de servidor. No invocar `POST /v1/integrations/ping` desde JavaScript de terceros ni incluir una clave en el widget.
- Las cookies de sesión son `HttpOnly`, `SameSite=None` y `Secure` en producción para permitir solicitudes entre Firebase Hosting y Render; en desarrollo usan `SameSite=Strict`. Se limitan a ocho horas. Los cambios requieren JSON y validación del origen.
- El backend no registra contraseñas, tokens, API keys ni NIP. Los registros de uso no incluyen IP; el campo de origen se limita a la solicitud de prueba.
- Aplicar la migración con el rol de Neon apropiado. El runtime debe usar un rol no superusuario y no propietario de las tablas; de lo contrario, PostgreSQL puede omitir RLS. El usuario de aplicación necesita `SELECT/INSERT/UPDATE` explícitos según las operaciones utilizadas.
- La cuenta inicial de plataforma debe ser creada y verificada por el operador. Los administradores deben usar MFA/SSO antes de producción.

## Consultas administrativas desde PowerShell

Usa una cuenta activa `platform_admin`. No copies el JWT: inicia sesión en el endpoint oficial y deja que PowerShell conserve la cookie `HttpOnly` en una única sesión web. El ejemplo solicita la contraseña como entrada segura y comprueba el rol antes de consultar las rutas administrativas:

```powershell
$portalOrigin = 'https://apibanco-e3112.web.app'
$headers = @{
   Accept = 'application/json'
   Origin = $portalOrigin
   Referer = "$portalOrigin/"
}

$email = Read-Host 'Correo del administrador'
$securePassword = Read-Host 'Contrasena' -AsSecureString
$passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
   $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
}
finally {
   [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
}

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
try {
   $loginBody = @{ email = $email; password = $password } | ConvertTo-Json
   Invoke-RestMethod `
      -Method Post `
      -Uri 'https://apibanco-4ytc.onrender.com/v1/auth/login' `
      -Headers $headers `
      -ContentType 'application/json' `
      -Body $loginBody `
      -WebSession $session | Out-Null
}
finally {
   $password = $null
   $loginBody = $null
   $securePassword.Dispose()
}

$me = Invoke-RestMethod `
   -Method Get `
   -Uri 'https://apibanco-4ytc.onrender.com/v1/me' `
   -Headers $headers `
   -WebSession $session
if ($me.role -ne 'platform_admin') {
   throw "Acceso denegado: el usuario autenticado no tiene rol platform_admin (rol actual: $($me.role))."
}

$users = Invoke-RestMethod `
   -Method Get `
   -Uri 'https://apibanco-4ytc.onrender.com/v1/admin/users?page=1&pageSize=25' `
   -Headers $headers `
   -WebSession $session

$auditLogs = Invoke-RestMethod `
   -Method Get `
   -Uri 'https://apibanco-4ytc.onrender.com/v1/admin/audit-logs?page=1&pageSize=25' `
   -Headers $headers `
   -WebSession $session

$me
$auditLogs
$users
```

El login establece `bk_session` para `apibanco-4ytc.onrender.com` con ruta `/`; en producción la cookie es `HttpOnly`, `Secure`, `SameSite=None` y host-only (sin atributo `Domain`). No se fabrica ni se imprime el JWT. El backend verifica también que el usuario siga activo y tenga rol `platform_admin`.

Un `401` indica cookie ausente, JWT inválido o sesión expirada; inicia sesión nuevamente para obtener una sesión vigente. Un `403` indica permisos insuficientes o, según el cuerpo de respuesta, un origen/organización no permitido; confirma el rol activo `platform_admin` y la autorización del entorno. Ambas rutas están registradas en `api/src/server.ts` y requieren `requireSession` y `requirePlatformAdmin`.

Si se expuso un JWT, considéralo comprometido y no lo reutilices. El endpoint de logout solo borra la cookie del cliente y no revoca un JWT copiado; la API no mantiene revocación individual de sesiones. Para invalidar los JWT existentes, rota `SESSION_SECRET` en Render y reinicia o vuelve a desplegar la API; esto cierra todas las sesiones activas. Después inicia sesión de nuevo como administrador verificado. No compartas el token en scripts, historial, repositorios ni conversaciones.

## Endpoints disponibles

- `POST /v1/organizations` — solicitar registro (pendiente).
- `POST /v1/auth/login`, `POST /v1/auth/logout`, `GET /v1/me` — sesión del portal.
- `GET /v1/applications`, `POST /v1/applications` — aplicaciones de la organización.
- `GET /v1/applications/{id}/keys`, `POST /v1/applications/{id}/keys`, `DELETE /v1/applications/{applicationId}/keys/{keyId}` — administrar claves.
- `POST /v1/integrations/ping` — validar identificación de aplicación en Sandbox.
- `GET /v1/admin/organizations`, `POST /v1/admin/organizations/{id}/decision` — consulta y aprobación/suspensión de organizaciones.
- `GET /v1/admin/users`, `GET /v1/admin/users/{id}`, `GET /v1/admin/roles`, `GET /v1/admin/audit-logs` — buscar/filtrar usuarios y consultar los roles e historial (solo platform_admin).
- `PATCH /v1/admin/users/{id}/role`, `PATCH /v1/admin/users/{id}/status` — asignar rol/organización y activar/desactivar cuentas desde el panel, con confirmación y protección del último administrador activo.
- `POST /v1/admin/organizations/{id}/api-access`, `GET /v1/admin/organizations/{id}/applications`, `POST /v1/admin/applications/{id}/api-access`, `DELETE /v1/admin/organizations/{organizationId}/applications/{applicationId}/keys/{keyId}` — habilitar/deshabilitar acceso al API por organización o aplicación, consultar metadatos de claves y revocarlas desde el panel de administración. Nunca se muestran secretos de claves.
- `GET /v1/admin/usage/summary` — resumen global y últimas 50 solicitudes a `/v1/integrations/ping` autenticadas con una clave vigente, incluyendo resultados bloqueados por estado de organización o permisos API. Las claves inválidas no se asocian a registros; el dominio de origen no incluye una ruta de página.

El esquema no registraba un nombre personal ni último acceso. El nombre ahora es opcional al registrar nuevas cuentas y se puede buscar; las cuentas antiguas muestran el correo como nombre alternativo. El último acceso se muestra como “No registrado” y no se inventa una fecha. La primera cuenta `platform_admin` continúa siendo un bootstrap operativo manual tras verificar identidad; después de aplicar 003, los administradores existentes pueden conceder roles desde el panel.
- `GET /docs`, `GET /openapi.json` — documentación interactiva y especificación.
- `GET /health/live`, `GET /health/ready` — comprobaciones operativas.

## Diagnóstico de integración APIBANCO

El portal ofrece un bloque **Integración APIBANCO** en el panel `platform_admin`. El backend usa `APIBANCO_BASE_URL` y `APIBANCO_API_KEY` para consultar los contratos comprobados en la API desplegada: `GET /health/live` y `POST /v1/integrations/ping` con `Authorization: Bearer <API key>`. El ping solo valida la identidad de la aplicación en Sandbox; no concede identidad ni permisos de usuario.

Configura ambos valores en el entorno del backend (Render: Environment), tomando la clave directamente del gestor de secretos. `api/.env.example` documenta los nombres; nunca guardes una clave real en ese archivo o en el repositorio. El módulo backend exige HTTPS, usa timeout, evita llamadas simultáneas duplicadas y no devuelve detalles internos ni la credencial en errores. Los endpoints proxy `/v1/admin/apibanco/health` y `/v1/admin/apibanco/ping` requieren sesión y rol `platform_admin`.

El contrato publicado no permite usar la API key para administrar organizaciones, usuarios, roles, aplicaciones o auditoría: esas rutas requieren una sesión de usuario y controles de permisos propios. No se exponen mediante este proxy.
