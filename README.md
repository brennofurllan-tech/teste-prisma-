# SHADOW Training

Aplicativo de gestão de treinos e alunos com API Node.js e banco PostgreSQL. O servidor entrega a interface em `shadow_training_app/` e persiste contas, treinos, registros e configurações no banco. A URL do banco e as credenciais ficam somente em variáveis de ambiente.

## Configuração local

Requer Node.js 22.9+ e PostgreSQL. O banco pode ser PostgreSQL gerenciado, incluindo Prisma Postgres.

1. Instale as dependências: `npm ci`.
2. Copie `.env.example` para `.env` e preencha `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` e `ADMIN_NAME`. Use uma senha administrativa exclusiva, com pelo menos 12 caracteres, e um segredo de sessão aleatório com pelo menos 32 caracteres.
3. Inicie o servidor:

```bash
npm start
```

4. Abra `http://localhost:3000`. O servidor cria as tabelas necessárias e provisiona a conta administrativa na primeira inicialização. A conta já existente com o mesmo e-mail não tem sua senha redefinida automaticamente.

Para gerar um segredo de sessão, use `openssl rand -hex 32`. Em produção, configure as mesmas variáveis no provedor de hospedagem, habilite HTTPS e defina `NODE_ENV=production`. Nunca publique o arquivo `.env` ou inclua a URL do banco no código do navegador.

## Conexão do banco e dados existentes

Use a URL de conexão PostgreSQL fornecida pelo provedor como `DATABASE_URL`. O usuário do banco precisa ter permissão para criar tabelas. A aplicação cria `app_users`, `training_logs` e `app_settings` ao iniciar.

Dados que estavam apenas no `localStorage` de uma versão anterior não são enviados automaticamente ao banco. Exporte uma cópia antes da atualização e use-a como referência para cadastrar novamente alunos, treinos e registros; proteja e apague o backup depois, pois ele pode conter dados pessoais. O arquivo `shadow_training_app/teste banco de dados` contém somente um exemplo de `pg_dump`/`pg_restore` que lê as URLs do ambiente. Verifique o banco de destino antes de restaurar um dump.

## Segurança

As senhas de usuários são derivadas com `scrypt` no servidor, e a sessão usa cookie `HttpOnly`/`SameSite=Strict`. A interface não conecta diretamente ao banco. Não use credenciais que já tenham sido publicadas: revogue-as no provedor, gere uma nova senha/token e atualize `DATABASE_URL` nas variáveis do servidor.
