"""Validate PR metadata without interpolating contributor text into shell code."""
import json
import os
import re
import subprocess

TIERS = ('low', 'medium', 'high', 'critical')


def tier(path):
    name = path.rsplit('/', 1)[-1]
    if path.startswith(('android/', 'ios/', 'macos/', 'windows/', 'tool/',
                        '.github/workflows/', '.github/actions/')) or name == 'CODEOWNERS':
        return 3
    if (path.startswith(('lib/', 'pigeons/', 'docs/governance/', '.github/'))
            or name in ('pubspec.yaml', 'pubspec.lock', 'AGENTS.md', 'SECURITY.md',
                        'AI_GOVERNANCE.md', 'CONTRIBUTING.md', '.pubignore')):
        return 2
    if path.endswith(('.md', '.png', '.jpg')):
        return 0
    if path.startswith(('example/', 'test/', 'passwordless_login/', 'banking_app/',
                        'secure_vault/', 'ai_agent_approval/')):
        return 1
    return 2


def validate(body, paths):
    def field(label):
        matches = re.findall(r'^' + re.escape(label) + r':[ \t]*(.*)$', body, re.M)
        value = matches[0].strip().lower() if len(matches) == 1 else ''
        if not value or value.startswith('[') or value in ('todo', 'tbd'):
            raise ValueError('Complete exactly one field for ' + label)
        return value

    assisted = field('AI assistance')
    if assisted not in ('yes', 'no'):
        raise ValueError('Declare AI assistance as yes or no')
    if assisted == 'yes' and field('Tool and scope') in ('none', 'n/a'):
        raise ValueError('Describe the tool and work performed')
    risk = field('Risk')
    minimum = max(map(tier, paths), default=0)
    if risk not in TIERS or TIERS.index(risk) < minimum:
        raise ValueError('Minimum risk is ' + TIERS[minimum])
    for label in ['Verification'] + (['Authorization', 'Rollback'] if risk == 'critical' else []):
        if field(label) in ('none', 'n/a'):
            raise ValueError('Provide evidence for ' + label)


if __name__ == '__main__':
    with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as event:
        body = json.load(event)['pull_request']['body'] or ''
    # Compare the merge result with its base parent, including both rename paths.
    diff = subprocess.check_output(['git', 'diff', '--no-renames', '--name-only',
                                    '-z', 'HEAD^1', 'HEAD'])
    try:
        validate(body, os.fsdecode(diff).split('\0')[:-1])
    except ValueError as error:
        raise SystemExit(str(error)) from None
