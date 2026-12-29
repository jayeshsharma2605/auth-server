-- DEV ONLY (loaded only with the "dev" profile, see application-dev.properties).
-- Registers jpa.student.registration as the application "student-api", with the same
-- permissions and roles it uses today. In production this is done through the admin API.
-- R__ = Flyway "repeatable" migration: re-run whenever this file changes; ON CONFLICT keeps it idempotent.

INSERT INTO application (name, description)
VALUES ('student-api', 'jpa.student.registration: students, schools, student profiles')
ON CONFLICT (name) DO NOTHING;

INSERT INTO app_permission (application_id, name, description)
SELECT a.id, p.name, p.description
FROM application a,
     (VALUES
        ('student:read',               'Read students'),
        ('student:write',              'Create / delete students'),
        ('course:read',                'Read schools'),
        ('course:write',               'Create schools'),
        ('student_profile:read',       'Read any student profile'),
        ('student_profile:create',     'Create student profiles'),
        ('student_profile:update',     'Update any student profile'),
        ('student_profile:delete',     'Delete student profiles'),
        ('student_profile:read_own',   'Read only your own profile'),
        ('student_profile:update_own', 'Update only your own profile'),
        ('user:manage',                'Manage student logins')
     ) AS p (name, description)
WHERE a.name = 'student-api'
ON CONFLICT (application_id, name) DO NOTHING;

INSERT INTO app_role (application_id, name, description)
SELECT a.id, r.name, r.description
FROM application a,
     (VALUES
        ('ADMIN',        'Full access to student-api'),
        ('ADMINTRAINEE', 'Read everything, update profiles'),
        ('STUDENT',      'Read, and manage own profile')
     ) AS r (name, description)
WHERE a.name = 'student-api'
ON CONFLICT DO NOTHING;

INSERT INTO role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('ADMIN', 'student:read'), ('ADMIN', 'student:write'),
    ('ADMIN', 'course:read'), ('ADMIN', 'course:write'),
    ('ADMIN', 'student_profile:read'), ('ADMIN', 'student_profile:create'),
    ('ADMIN', 'student_profile:update'), ('ADMIN', 'student_profile:delete'),
    ('ADMIN', 'user:manage'),

    ('ADMINTRAINEE', 'student:read'), ('ADMINTRAINEE', 'course:read'),
    ('ADMINTRAINEE', 'student_profile:read'), ('ADMINTRAINEE', 'student_profile:update'),

    ('STUDENT', 'student:read'), ('STUDENT', 'course:read'),
    ('STUDENT', 'student_profile:read_own'), ('STUDENT', 'student_profile:update_own')
) AS m (role_name, permission_name)
JOIN application a    ON a.name = 'student-api'
JOIN app_role r       ON r.application_id = a.id AND r.name = m.role_name
JOIN app_permission p ON p.application_id = a.id AND p.name = m.permission_name
ON CONFLICT DO NOTHING;
