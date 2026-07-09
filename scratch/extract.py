import re

def main():
    html = open("scratch/temp.html", "r", encoding="utf-8").read()
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    extracted = [s for s in scripts if 'timelineChart' in s][0]
    
    mocks = """
const Chart = function() {
    return {
        options: {},
        data: {}
    };
};
Chart.defaults = { color: '', font: { family: '' } };
const GRID = {};
const document = {
    getElementById: () => {
        return {
            getContext: () => ({}),
            style: {}
        };
    }
};
const localStorage = {
    getItem: () => "admin",
    clear: () => {}
};
const window = {
    location: { href: "" }
};
const fetch = () => Promise.resolve({ ok: true, json: () => Promise.resolve([]) });
"""
    
    open("scratch/temp_extracted.js", "w", encoding="utf-8").write(mocks + extracted)
    print("Extracted script written to scratch/temp_extracted.js")

if __name__ == "__main__":
    main()
