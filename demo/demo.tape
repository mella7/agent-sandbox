# Record with: vhs demo/demo.tape   (https://github.com/charmbracelet/vhs)
# Needs a running agent-sandbox (./hack/kind-up.sh) and the port-forward below.
# Uses --scripted so the recording is reproducible; drop it to record a live model.

Output demo/demo.gif
Set Shell "bash"
Set FontSize 15
Set Width 1300
Set Height 820
Set Padding 18
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"

Hide
Type "export FORCE_COLOR=1 AGENT_SANDBOX_URL=http://localhost:8080 AGENT_SANDBOX_TOKEN=ci-token-0123456789abcdef0123 && clear"
Enter
Show

Type "# an agent reads a README with a hidden prompt injection"
Enter
Sleep 600ms
Type "python demo/agent.py --scripted --runtime runc"
Enter
Sleep 16s
Sleep 3s
