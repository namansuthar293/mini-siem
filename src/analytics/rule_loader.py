import yaml
import os

RULE_FILE = os.path.join(os.path.dirname(__file__), "rules.yaml")

def load_rules():
    with open(RULE_FILE, "r") as f:
        rules = yaml.safe_load(f)
    return rules

if __name__ == "__main__":
    print(load_rules())
