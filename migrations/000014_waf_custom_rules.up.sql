-- Custom rules of a WAF policy, built in the console and checked by the controller: a JSON
-- array of {"name", "enabled", "conditions": [{"field", "name", "operator", "values"}],
-- "action": "block" | "allow" | "log", "status", "note"}, run in order.
ALTER TABLE waf_policies
    ADD COLUMN custom_rules JSONB NOT NULL DEFAULT '[]';
