-- A Sandbox stopped because its server shut down (its node asked Control to stop it) ends with
-- stop_reason 'server_shutdown'.
ALTER TABLE sandboxes DROP CONSTRAINT sandboxes_stop_reason_check;
ALTER TABLE sandboxes ADD CONSTRAINT sandboxes_stop_reason_check
    CHECK (stop_reason IN ('stopped', 'idle', 'server_shutdown', 'vm_lost'));
