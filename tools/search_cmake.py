import os

found = []
for root, _, files in os.walk('seL4-17.0.0'):
    for f in files:
        if f.endswith('.cmake') or f == 'CMakeLists.txt':
            p = os.path.join(root, f)
            with open(p, 'r', encoding='utf-8', errors='ignore') as fp:
                s = fp.read()
                if 'REPLACE ":"' in s or 'REPLACE ":"' in s:
                    found.append(p)

print("Found in:")
for p in found:
    print(" -", p)
