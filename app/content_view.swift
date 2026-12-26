import SwiftUI

struct ProcessEntry: Identifiable {
    let id: Int
    let pid: Int
    let name: String
}

struct InjectView: View {
    @State private var phase: InjectPhase = .idle
    @State private var processes: [ProcessEntry] = []
    @State private var selectedPID: Int? = nil
    @State private var dylibPath: String = ""
    @State private var statusText: String = "Tap 'Initialize Exploit' to begin."
    @State private var isExploitReady: Bool = false
    @State private var kernelBase: UInt64 = 0
    @State private var kernelSlide: UInt64 = 0
    @State private var searchText: String = ""
    @State private var isInjecting: Bool = false
    @State private var showDylibAlert: Bool = false

    private var filteredProcesses: [ProcessEntry] {
        if searchText.isEmpty { return processes }
        return processes.filter {
            $0.name.localizedCaseInsensitiveContains(searchText) ||
            String($0.pid).contains(searchText)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            headerSection
            statusBar

            if isExploitReady {
                readyContent
            } else {
                idleContent
            }
        }
        .background(Color.black)
        .navigationTitle("Terminus Inject")
        .navigationBarTitleDisplayMode(.inline)
        .preferredColorScheme(.dark)
    }

    // MARK: - Header

    private var headerSection: some View {
        VStack(spacing: 4) {
            Text("TERMINUS")
                .font(.system(size: 28, weight: .black, design: .monospaced))
                .foregroundColor(.green)

            Text("ANE Kernel R/W \u{00B7} Dylib Injector")
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .foregroundColor(.green.opacity(0.6))

            if kernelSlide != 0 {
                Text("slide: 0x\(String(kernelSlide, radix: 16))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.green.opacity(0.5))
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
        .background(Color.black)
    }

    // MARK: - Status bar

    private var statusBar: some View {
        HStack {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)

            Text(statusText)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(.white.opacity(0.8))
                .lineLimit(2)

            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color.white.opacity(0.05))
    }

    private var statusColor: Color {
        switch phase {
        case .idle:      return .gray
        case .kaslr:     return .yellow
        case .exploit:   return .orange
        case .ready:     return .green
        case .injecting: return .blue
        case .done:      return .green
        case .failed:    return .red
        @unknown default: return .gray
        }
    }

    // MARK: - Idle content

    private var idleContent: some View {
        VStack(spacing: 20) {
            Spacer()
            phaseIndicator

            Button(action: initExploit) {
                HStack {
                    Image(systemName: "bolt.fill")
                    Text(phase == .idle ? "Initialize Exploit" : "Running...")
                }
                .font(.system(size: 16, weight: .semibold, design: .monospaced))
                .foregroundColor(.black)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(
                    phase == .idle ? Color.green : Color.green.opacity(0.3)
                )
                .cornerRadius(10)
            }
            .disabled(phase != .idle)
            .padding(.horizontal, 24)

            Spacer()
        }
    }

    private var phaseIndicator: some View {
        VStack(spacing: 8) {
            phaseRow("KASLR Recovery", active: phase.rawValue >= InjectPhase.kaslr.rawValue,
                     done: phase.rawValue > InjectPhase.kaslr.rawValue)
            phaseRow("ANE Exploit", active: phase.rawValue >= InjectPhase.exploit.rawValue,
                     done: phase.rawValue > InjectPhase.exploit.rawValue)
            phaseRow("Socket Carrier", active: phase.rawValue >= InjectPhase.ready.rawValue,
                     done: phase.rawValue >= InjectPhase.ready.rawValue)
        }
        .padding(.horizontal, 32)
    }

    private func phaseRow(_ title: String, active: Bool, done: Bool) -> some View {
        HStack {
            Image(systemName: done ? "checkmark.circle.fill" : (active ? "circle.dotted" : "circle"))
                .foregroundColor(done ? .green : (active ? .yellow : .gray))
                .font(.system(size: 14))

            Text(title)
                .font(.system(size: 14, design: .monospaced))
                .foregroundColor(active ? .white : .gray)

            Spacer()
        }
    }

    // MARK: - Ready content

    private var readyContent: some View {
        VStack(spacing: 0) {
            dylibInputSection
            processListSection
            injectButton
        }
    }

    private var dylibInputSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("DYLIB PATH")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(.green.opacity(0.6))

            HStack {
                TextField("/path/to/library.dylib", text: $dylibPath)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(.white)
                    .textFieldStyle(.plain)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)

                Button(action: { showDylibAlert = true }) {
                    Image(systemName: "folder")
                        .foregroundColor(.green)
                }
                .alert("Enter Dylib Path", isPresented: $showDylibAlert) {
                    TextField("Full path to .dylib", text: $dylibPath)
                    Button("OK", role: .cancel) {}
                }
            }
            .padding(10)
            .background(Color.white.opacity(0.05))
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color.green.opacity(0.3), lineWidth: 1)
            )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var processListSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("PROCESSES")
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(.green.opacity(0.6))

                Spacer()

                Button(action: refreshProcesses) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12))
                        .foregroundColor(.green)
                }

                Text("\(processes.count)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.gray)
            }

            HStack {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(.gray)
                    .font(.system(size: 12))

                TextField("Filter processes...", text: $searchText)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(.white)
                    .textFieldStyle(.plain)
            }
            .padding(8)
            .background(Color.white.opacity(0.03))
            .cornerRadius(6)

            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(filteredProcesses) { proc in
                        processRow(proc)
                    }
                }
            }
        }
        .padding(.horizontal, 16)
    }

    private func processRow(_ proc: ProcessEntry) -> some View {
        Button(action: {
            selectedPID = proc.pid
        }) {
            HStack {
                Text(String(format: "%5d", proc.pid))
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(.green.opacity(0.7))
                    .frame(width: 50, alignment: .trailing)

                Text(proc.name)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundColor(.white)
                    .lineLimit(1)

                Spacer()

                if selectedPID == proc.pid {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundColor(.green)
                        .font(.system(size: 14))
                }
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 10)
            .background(
                selectedPID == proc.pid
                    ? Color.green.opacity(0.1)
                    : Color.clear
            )
            .cornerRadius(4)
        }
    }

    private var injectButton: some View {
        Button(action: performInjection) {
            HStack {
                if isInjecting {
                    ProgressView()
                        .progressViewStyle(CircularProgressViewStyle(tint: .black))
                        .scaleEffect(0.8)
                } else {
                    Image(systemName: "syringe.fill")
                }
                Text(isInjecting ? "Injecting..." : "Inject Dylib")
            }
            .font(.system(size: 16, weight: .semibold, design: .monospaced))
            .foregroundColor(.black)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(canInject ? Color.green : Color.green.opacity(0.3))
            .cornerRadius(10)
        }
        .disabled(!canInject)
        .padding(16)
    }

    private var canInject: Bool {
        isExploitReady && selectedPID != nil && !dylibPath.isEmpty && !isInjecting
    }

    // MARK: - Actions

    private func initExploit() {
        statusText = "Initializing KASLR recovery..."

        ExploitInit { newPhase in
            DispatchQueue.main.async {
                self.phase = newPhase
                switch newPhase {
                case .kaslr:
                    self.statusText = "Recovering KASLR slide..."
                case .exploit:
                    self.statusText = "Running ANE exploit..."
                case .ready:
                    self.isExploitReady = true
                    self.kernelBase = ExploitKernelBase()
                    self.kernelSlide = ExploitKernelSlide()
                    self.statusText = "KRW ready. Select a process and dylib."
                    self.refreshProcesses()
                case .failed:
                    self.statusText = "Exploit failed. Check console for details."
                default:
                    break
                }
            }
        }
    }

    private func refreshProcesses() {
        let raw = ListProcesses() as? [[String: Any]] ?? []
        processes = raw.enumerated().map { idx, dict in
            ProcessEntry(
                id: idx,
                pid: (dict["pid"] as? Int) ?? 0,
                name: (dict["name"] as? String) ?? "?"
            )
        }
    }

    private func performInjection() {
        guard let pid = selectedPID, !dylibPath.isEmpty else { return }

        isInjecting = true
        phase = .injecting
        statusText = "Starting injection into PID \(pid)..."

        DispatchQueue.global(qos: .userInitiated).async {
            let result = InjectDylib(Int32(pid), self.dylibPath) { status in
                DispatchQueue.main.async {
                    self.statusText = status ?? "Unknown"
                }
            }

            DispatchQueue.main.async {
                self.isInjecting = false
                if result == 0 {
                    self.phase = .done
                    self.statusText = "Injection successful!"
                } else {
                    self.phase = .ready
                    self.statusText = "Injection failed (code \(result)). Check console."
                }
            }
        }
    }
}
