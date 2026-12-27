-- Synthetic data for a fresh lab only. No account credentials or active sessions.
INSERT INTO psina.studios(id,name) VALUES ('surf','Прибой'),('isolated','Контроль');
INSERT INTO psina.principals(studio_id,id,display_name) VALUES
    ('surf','owner','Владелец студии'),('surf','admin','Администратор интеграций'),
    ('surf','approver','Согласующий'),('surf','anna','Анна'),('surf','ilya','Илья'),
    ('surf','north-lead','Руководитель North'),('surf','control','Участник North'),
    ('surf','dual','Участник обоих проектов'),('isolated','outside','Другой контур');
INSERT INTO psina.projects(studio_id,id,name) VALUES ('surf','tide','Tide'),('surf','north','North');
INSERT INTO psina.memberships(studio_id,id,principal_id,project_id,role) VALUES
    ('surf','owner-role','owner',NULL,'owner'),('surf','admin-role','admin',NULL,'admin'),
    ('surf','tide-lead','anna','tide','lead'),('surf','north-lead','north-lead','north','lead'),
    ('surf','north-only','control','north','member'),('isolated','outside-role','outside',NULL,'owner');
INSERT INTO psina.identities(id,studio_id,principal_id,issuer,subject,status) VALUES
    ('dual-old','surf','dual','https://old.invalid','42','revoked'),
    ('dual-new','surf','dual','https://new.invalid','42','active'),
    ('other','isolated','outside','https://new.invalid','42','active');
