import os
import shutil

count = 0
for root, _, files in os.walk('seL4-17.0.0'):
    for f in files:
        p = os.path.join(root, f)
        if os.path.islink(p):
            continue
        try:
            with open(p, 'r', encoding='utf-8', errors='ignore') as fp:
                content = fp.read().strip()
                if '\n' not in content and len(content) < 120 and (content.startswith('../') or content.startswith('./')):
                    target = os.path.normpath(os.path.join(root, content))
                    if os.path.isfile(target):
                        fp.close()
                        shutil.copyfile(target, p)
                        print(f"Resolved symlink: {p} -> {target}")
                        count += 1
        except Exception as e:
            pass

print(f"Total resolved symlinks: {count}")
