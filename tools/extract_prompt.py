import json

full_path = r"C:\Users\Akash.J\.gemini\antigravity\brain\1d62158f-f187-4768-9baa-9b078ccbfa90\.system_generated\logs\transcript_full.jsonl"
with open(full_path, "r", encoding="utf-8") as f:
    for line in f:
        if '"step_index":22229' in line or '"step_index": 22229' in line:
            data = json.loads(line)
            with open("round6_prompt.txt", "w", encoding="utf-8") as out:
                out.write(data["content"])
            print("Extracted round6_prompt.txt successfully")
            break
