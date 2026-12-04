ALTER TABLE waf_policies
    DROP COLUMN ip_log_trusted,
    DROP COLUMN ip_trusted,
    DROP COLUMN ip_allow,
    DROP COLUMN ip_block;
