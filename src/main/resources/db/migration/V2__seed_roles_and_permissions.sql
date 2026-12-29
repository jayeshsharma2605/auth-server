-- V2: what EVERY installation of auth-server needs, and nothing application-specific.
-- auth-server is itself an application: its permissions protect its own admin features.
-- Applications such as student-api are registered as DATA (dev seed now, admin API later),
-- never in these migrations.

INSERT INTO application (name, description) VALUES
    ('auth-server', 'This identity provider: users, applications and clients');

INSERT INTO app_permission (application_id, name, description)
SELECT a.id, p.name, p.description
FROM application a,
     (VALUES
        ('user:read',          'List and view users'),
        ('user:manage',        'Create, disable, enable users and reset passwords'),
        ('application:manage', 'Register applications, their roles and permissions'),
        ('client:manage',      'Register client apps (redirect URIs, secrets)')
     ) AS p (name, description)
WHERE a.name = 'auth-server';

INSERT INTO app_role (application_id, name, description)
SELECT id, 'ADMIN', 'Administers auth-server' FROM application WHERE name = 'auth-server';

INSERT INTO role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM app_role r
JOIN application a    ON a.id = r.application_id AND a.name = 'auth-server'
JOIN app_permission p ON p.application_id = a.id
WHERE r.name = 'ADMIN';
