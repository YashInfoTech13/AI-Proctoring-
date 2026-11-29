const R = require('../runner.js');
const T = [{ input: '3 4\n', output: '7' }, { input: '10 -2\n', output: '8' }];
(async () => {
  console.log('info', JSON.stringify(R.info()));
  const cases = [
    ['python ok', 'python', 'a,b=map(int,input().split())\nprint(a+b)'],
    ['js ok', 'javascript', "const [a,b]=require('fs').readFileSync(0,'utf8').trim().split(/\\s+/).map(Number);console.log(a+b)"],
    ['c ok', 'c', '#include <stdio.h>\nint main(){int a,b;scanf("%d %d",&a,&b);printf("%d\\n",a+b);return 0;}'],
    ['cpp ok', 'cpp', '#include <iostream>\nint main(){long a,b;std::cin>>a>>b;std::cout<<a+b<<"\\n";}'],
    ['java ok', 'java', 'import java.util.*;public class Main{public static void main(String[] x){Scanner s=new Scanner(System.in);System.out.println(s.nextInt()+s.nextInt());}}'],
    ['wrong answer', 'python', 'print(0)'],
    ['compile error', 'c', 'int main( { return 0; }'],
    ['infinite loop', 'python', 'while True: pass'],
    ['memory bomb', 'python', 'x=[0]*(10**10)'],
    ['fork bomb', 'python', 'import os\nwhile True:\n  try: os.fork()\n  except Exception: pass'],
    ['huge output', 'c', '#include <stdio.h>\nint main(){for(;;)puts("spam spam spam spam");}'],
    ['network', 'python', 'import urllib.request\nprint(urllib.request.urlopen("http://example.com",timeout=2).status)'],
    ['big file', 'python', 'open("x","w").write("a"*10**8)\nprint(7)'],
  ];
  for (const [name, lang, code] of cases) {
    const t0 = Date.now(); const r = await R.run({ lang, code, tests: T, timeLimit: 2 });
    console.log(name.padEnd(14), 'compile:', r.compile.ok ? 'ok' : 'ERR ' + (r.compile.error || '').split('\n')[0].slice(0, 50), '| passed', r.passed + '/' + r.total, '|', r.results.map(x => x.status).join(','), '|', Date.now() - t0, 'ms');
  }
})();
