with open('seL4-17.0.0/CMakeLists.txt', 'r', encoding='utf-8', errors='ignore') as f:
    lines = f.readlines()

for i, l in enumerate(lines[485:530], 486):
    print(f"{i}: {l}", end="")
