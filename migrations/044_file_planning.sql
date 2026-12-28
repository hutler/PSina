-- File decisions run on pooled connections under the one-second activity
-- deadline. Plan their explicit joins in written order, starting with the
-- installation and indexed identifiers. Scope this to the file RPC only.
-- No rows, grant decisions or previous authorizations are cached.
ALTER FUNCTION psina.files_rpc(text,text,jsonb,bytea) SET join_collapse_limit = 1;
