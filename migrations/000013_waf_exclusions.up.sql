-- Exclusions of a WAF policy, checked by the controller: a JSON array of
-- {"kind": "rule_field", "path": "/blog/post", "rule_id": 942100, "field_type": "arg",
--  "field": "content", "note": "..."}. kind is rule_field, rule, field or waf.
ALTER TABLE waf_policies
    ADD COLUMN exclusions JSONB NOT NULL DEFAULT '[]';
