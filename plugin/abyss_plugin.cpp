// abyss compiler plugin.
//
// Built twice from this file:
//   abyss_plugin.so  clang frontend plugin (-fplugin=) and LLVM pass plugin (-fpass-plugin=)
//   abyss_pass.so    the pass alone (-DABYSS_PASS_ONLY), for lld's --load-pass-plugin= in
//                    LTO links; lld has no clang symbols, so it cannot load the first one.
// It extracts facts
// and writes them as JSON lines, one file per translation unit (or per LTO link). It does
// nothing else: merging, indexing and every query live on the Rust side. Keep it that
// way -- this file is the only part of abyss that has to follow LLVM's C++ API.
//
// Output location:
//   $ABYSS_FRAGMENT_DIR/<hash of output path>.abyss.jsonl        (set by `abyss build`)
//   <output file>.abyss.jsonl                                    (when the variable is unset)
// LTO-time facts use the suffix .lto.abyss.jsonl.
//
// Record kinds ("k"): tu (header), fn, call, rec, gv (from the AST); ir, loop (from IR).

#ifndef ABYSS_PASS_ONLY
#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/Mangle.h"
#include "clang/AST/RecordLayout.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Basic/TargetInfo.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#endif
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include <unistd.h>

namespace {

// File access goes through libc (fopen, getcwd), never through llvm::sys::fs or
// raw_fd_ostream. clang can run with an IO sandbox that aborts the compile when LLVM's
// own file functions are called outside its virtual file system, and a plugin cannot
// reliably switch that off: the flag is a thread-local the plugin gets its own copy of.

constexpr int FormatVersion = 1;
constexpr unsigned MaxListEntries = 256;

// ---------------------------------------------------------------------------------------
// Paths and output
// ---------------------------------------------------------------------------------------

std::string currentDir() {
  char Buf[4096];
  if (!::getcwd(Buf, sizeof(Buf)))
    return std::string();
  return std::string(Buf);
}

// Absolute, lexically normalized path. Relative paths are taken from `Dir`, or from the
// working directory when `Dir` is empty. The Rust side normalizes DWARF paths the same
// way; the two must agree for facts to join on file names.
std::string absolutePath(llvm::StringRef P, llvm::StringRef Dir = "") {
  if (P.empty())
    return std::string();
  llvm::SmallString<256> S;
  if (llvm::sys::path::is_absolute(P)) {
    S = P;
  } else {
    if (Dir.empty() || !llvm::sys::path::is_absolute(Dir)) {
      S = currentDir();
      if (!Dir.empty())
        llvm::sys::path::append(S, Dir);
    } else {
      S = Dir;
    }
    llvm::sys::path::append(S, P);
  }
  llvm::sys::path::remove_dots(S, /*remove_dot_dot=*/true);
  return std::string(S);
}

std::string hashHex(llvm::StringRef S) {
  uint64_t H = 0xcbf29ce484222325ULL; // FNV-1a
  for (unsigned char C : S) {
    H ^= C;
    H *= 0x100000001b3ULL;
  }
  static const char Digits[] = "0123456789abcdef";
  std::string Out(16, '0');
  for (int I = 15; I >= 0; --I, H >>= 4)
    Out[I] = Digits[H & 0xf];
  return Out;
}

std::vector<std::string> selfCommandLine() {
  std::vector<std::string> Args;
  std::string Raw;
  if (FILE *F = std::fopen("/proc/self/cmdline", "rb")) {
    char Buf[4096];
    size_t N;
    while ((N = std::fread(Buf, 1, sizeof(Buf), F)) > 0)
      Raw.append(Buf, N);
    std::fclose(F);
  }
  llvm::StringRef Data = Raw;
  while (!Data.empty()) {
    auto [Head, Tail] = Data.split('\0');
    Args.push_back(std::string(Head));
    Data = Tail;
  }
  return Args;
}

std::string outputFromCommandLine(const std::vector<std::string> &Args) {
  std::string Out;
  for (size_t I = 1; I < Args.size(); ++I) {
    llvm::StringRef A = Args[I];
    if (A == "-o" && I + 1 < Args.size())
      Out = Args[I + 1];
    else if (A.starts_with("--output="))
      Out = std::string(A.substr(9));
    else if (A.starts_with("-o") && A.size() > 2 && !A.starts_with("-object"))
      Out = std::string(A.substr(2));
  }
  return Out;
}

bool isTemporaryPath(llvm::StringRef P) {
  if (P.starts_with("/tmp/"))
    return true;
  if (const char *T = std::getenv("TMPDIR"))
    if (*T && P.starts_with(T))
      return true;
  return false;
}

class Sink {
public:
  // Opens (and truncates) the fragment for one translation unit or LTO link and writes
  // its header record. Returns false when there is nowhere sensible to write.
  bool open(llvm::StringRef Out, llvm::StringRef Src, llvm::StringRef Phase,
            llvm::StringRef Triple, int OptLevel) {
    close();
    std::string Cwd = currentDir();
    std::string AbsOut = (Out.empty() || Out == "-") ? std::string() : absolutePath(Out);
    std::string AbsSrc = absolutePath(Src);
    const char *Suffix = Phase == "lto" ? ".lto.abyss.jsonl" : ".abyss.jsonl";

    std::string Path;
    const char *Dir = std::getenv("ABYSS_FRAGMENT_DIR");
    if (Dir && *Dir) {
      // A temporary object (compile and link in one command) gets a new name on every
      // build, so key on the source file instead to keep one fragment per unit.
      std::string Key = (AbsOut.empty() || isTemporaryPath(AbsOut)) ? AbsSrc : AbsOut;
      if (Key.empty())
        return false;
      Path = std::string(Dir) + "/" + hashHex(Key) + Suffix;
    } else {
      if (AbsOut.empty() || isTemporaryPath(AbsOut))
        return false;
      Path = AbsOut + Suffix;
    }

    File = std::fopen(Path.c_str(), "w");
    if (!File) {
      llvm::errs() << "abyss: cannot write " << Path << "\n";
      return false;
    }
    std::vector<std::string> Cmd = selfCommandLine();
    record([&](llvm::json::OStream &J) {
      J.attribute("k", "tu");
      J.attribute("v", FormatVersion);
      J.attribute("phase", Phase);
      J.attribute("src", AbsSrc);
      J.attribute("out", AbsOut);
      J.attribute("cwd", Cwd);
      J.attribute("triple", Triple);
      J.attribute("opt", OptLevel);
      J.attributeArray("cmd", [&] {
        for (const std::string &A : Cmd)
          J.value(A);
      });
    });
    return true;
  }

  bool isOpen() const { return File != nullptr; }

  template <typename Fn> void record(Fn &&Body) {
    if (!File)
      return;
    std::string Line;
    {
      llvm::raw_string_ostream OS(Line);
      llvm::json::OStream J(OS);
      J.object([&] { Body(J); });
    }
    Line.push_back('\n');
    std::fwrite(Line.data(), 1, Line.size(), File);
    std::fflush(File);
  }

  void close() {
    if (File)
      std::fclose(File);
    File = nullptr;
  }

  ~Sink() { close(); }

private:
  FILE *File = nullptr;
};

// One clang -cc1 process handles one translation unit; the frontend action opens the
// sink and the IR pass, running later in the same process, appends to it.
Sink CompileSink;
bool CompileSinkOpened = false;
Sink LtoSink;
bool LtoSinkOpened = false;

#ifndef ABYSS_PASS_ONLY
// ---------------------------------------------------------------------------------------
// AST facts
// ---------------------------------------------------------------------------------------

using namespace clang;

// Number of decision points + 1 (cyclomatic complexity of the source as written).
class ComplexityCounter : public RecursiveASTVisitor<ComplexityCounter> {
public:
  unsigned Count = 1;
  bool VisitIfStmt(IfStmt *) { return bump(); }
  bool VisitForStmt(ForStmt *) { return bump(); }
  bool VisitWhileStmt(WhileStmt *) { return bump(); }
  bool VisitDoStmt(DoStmt *) { return bump(); }
  bool VisitCXXForRangeStmt(CXXForRangeStmt *) { return bump(); }
  bool VisitCaseStmt(CaseStmt *) { return bump(); }
  bool VisitCXXCatchStmt(CXXCatchStmt *) { return bump(); }
  bool VisitConditionalOperator(ConditionalOperator *) { return bump(); }
  bool VisitBinaryOperator(BinaryOperator *B) {
    if (B->isLogicalOp())
      ++Count;
    return true;
  }

private:
  bool bump() {
    ++Count;
    return true;
  }
};

class FactVisitor : public RecursiveASTVisitor<FactVisitor> {
public:
  FactVisitor(ASTContext &Ctx, Sink &Out)
      : Ctx(Ctx), SM(Ctx.getSourceManager()), Names(Ctx), Out(Out),
        Policy(Ctx.getPrintingPolicy()) {
    Policy.SuppressTagKeyword = false;
    Policy.Bool = true;
  }

  bool shouldVisitTemplateInstantiations() const { return true; }
  bool shouldVisitImplicitCode() const { return false; }

  bool TraverseDecl(Decl *D) {
    if (!D)
      return true;
    if (D->isInvalidDecl())
      return true;
    const auto *FD = dyn_cast<FunctionDecl>(D);
    if (FD) {
      // Template patterns have no concrete code; their instantiations are visited as
      // separate declarations.
      if (FD->isDependentContext())
        return true;
      if (inSystemHeader(FD->getLocation()))
        return true;
    }
    const FunctionDecl *Saved = Current;
    if (FD && FD->doesThisDeclarationHaveABody())
      Current = FD;
    bool Result = RecursiveASTVisitor<FactVisitor>::TraverseDecl(D);
    Current = Saved;
    return Result;
  }

  bool VisitFunctionDecl(FunctionDecl *D) {
    if (!D->doesThisDeclarationHaveABody() || D->isDependentContext())
      return true;
    if (isa<CXXDeductionGuideDecl>(D))
      return true;
    std::string Linkage = linkageName(D);
    if (Linkage.empty())
      return true;
    ComplexityCounter Complexity;
    Complexity.TraverseStmt(D->getBody());
    Location Begin = locate(D->getLocation());
    Location End = locate(D->getEndLoc());
    Out.record([&](llvm::json::OStream &J) {
      J.attribute("k", "fn");
      J.attribute("name", Linkage);
      J.attribute("display", D->getQualifiedNameAsString());
      J.attribute("file", Begin.File);
      J.attribute("line", Begin.Line);
      J.attribute("end", End.Line);
      J.attribute("ret", D->getReturnType().getAsString(Policy));
      J.attributeArray("params", [&] {
        for (const ParmVarDecl *P : D->parameters()) {
          J.object([&] {
            J.attribute("n", P->getNameAsString());
            J.attribute("t", P->getType().getAsString(Policy));
          });
        }
      });
      J.attribute("static", !D->isExternallyVisible());
      J.attribute("inline", D->isInlined());
      J.attribute("variadic", D->isVariadic());
      J.attribute("cx", Complexity.Count);
    });
    return true;
  }

  bool VisitCallExpr(CallExpr *E) {
    if (!Current)
      return true;
    std::string From = linkageName(Current);
    if (From.empty())
      return true;
    std::string To;
    const char *Kind = "indirect";
    if (const FunctionDecl *Callee = E->getDirectCallee()) {
      if (Callee->isDependentContext())
        return true;
      To = linkageName(Callee);
      Kind = "direct";
      if (const auto *MCE = dyn_cast<CXXMemberCallExpr>(E)) {
        const CXXMethodDecl *MD = MCE->getMethodDecl();
        const auto *ME = dyn_cast<MemberExpr>(MCE->getCallee()->IgnoreParens());
        if (MD && MD->isVirtual() && !(ME && ME->hasQualifier()))
          Kind = "virtual";
      }
    } else if (E->isTypeDependent() || E->getCallee()->isTypeDependent()) {
      return true;
    }
    Location Loc = locate(E->getExprLoc());
    if (!SeenCalls.insert(std::make_tuple(From, To, Loc.Line, Loc.Col)).second)
      return true;
    Out.record([&](llvm::json::OStream &J) {
      J.attribute("k", "call");
      J.attribute("from", From);
      if (To.empty())
        J.attribute("to", nullptr);
      else
        J.attribute("to", To);
      J.attribute("kind", Kind);
      J.attribute("file", Loc.File);
      J.attribute("line", Loc.Line);
      J.attribute("col", Loc.Col);
    });
    return true;
  }

  bool VisitRecordDecl(RecordDecl *RD) {
    if (!RD->isCompleteDefinition() || RD->isDependentType() || RD->isImplicit() ||
        RD->isInvalidDecl() || inSystemHeader(RD->getLocation()))
      return true;
    const auto *CXX = dyn_cast<CXXRecordDecl>(RD);
    if (CXX && CXX->isLambda())
      return true;
    std::string Name;
    if (RD->getIdentifier() == nullptr) {
      const TypedefNameDecl *TD = RD->getTypedefNameForAnonDecl();
      if (!TD)
        return true; // anonymous member struct: reported through its parent's fields
      Name = TD->getQualifiedNameAsString();
    } else {
      // Includes template arguments, so Box<long> and Box<char> stay apart.
      llvm::raw_string_ostream OS(Name);
      RD->getNameForDiagnostic(OS, Policy, /*Qualified=*/true);
    }
    const ASTRecordLayout &Layout = Ctx.getASTRecordLayout(RD);
    uint64_t SizeBits = Ctx.toBits(Layout.getSize());
    Location Loc = locate(RD->getLocation());

    struct FieldFact {
      std::string Name, Type;
      uint64_t OffsetBits, SizeBits;
    };
    std::vector<FieldFact> Fields;
    unsigned Index = 0;
    for (const FieldDecl *F : RD->fields()) {
      uint64_t Offset = Layout.getFieldOffset(Index++);
      uint64_t Bits = 0;
      QualType T = F->getType();
      if (F->isBitField())
        Bits = F->getBitWidthValue();
      else if (!T->isIncompleteType() && !T->isDependentType())
        Bits = Ctx.getTypeSize(T);
      Fields.push_back({F->getNameAsString(), T.getAsString(Policy), Offset, Bits});
    }

    // Padding is only well defined here for plain aggregates; base classes and vtable
    // pointers occupy space this walk does not see.
    bool Plain = !RD->isUnion() && (!CXX || (CXX->getNumBases() == 0 && !CXX->isDynamicClass()));
    uint64_t PadBits = 0;
    if (Plain) {
      uint64_t Cursor = 0;
      for (const FieldFact &F : Fields) {
        if (F.OffsetBits > Cursor)
          PadBits += F.OffsetBits - Cursor;
        Cursor = std::max(Cursor, F.OffsetBits + F.SizeBits);
      }
      if (SizeBits > Cursor)
        PadBits += SizeBits - Cursor;
    }

    Out.record([&](llvm::json::OStream &J) {
      J.attribute("k", "rec");
      J.attribute("name", Name);
      J.attribute("kind", RD->isUnion() ? "union" : (RD->isClass() ? "class" : "struct"));
      J.attribute("file", Loc.File);
      J.attribute("line", Loc.Line);
      J.attribute("size", (int64_t)(SizeBits / 8));
      J.attribute("align", (int64_t)Layout.getAlignment().getQuantity());
      if (Plain)
        J.attribute("pad", (int64_t)(PadBits / 8));
      J.attributeArray("fields", [&] {
        for (const FieldFact &F : Fields) {
          J.object([&] {
            J.attribute("n", F.Name);
            J.attribute("t", F.Type);
            J.attribute("off", (int64_t)F.OffsetBits);
            J.attribute("bits", (int64_t)F.SizeBits);
          });
        }
      });
    });
    return true;
  }

  bool VisitVarDecl(VarDecl *VD) {
    if (!VD->hasGlobalStorage() || VD->isThisDeclarationADefinition() != VarDecl::Definition)
      return true;
    if (VD->isTemplated() || VD->getType()->isDependentType() || inSystemHeader(VD->getLocation()))
      return true;
    if (isa<ParmVarDecl>(VD) || isa<DecompositionDecl>(VD))
      return true;
    std::string Linkage = linkageName(VD);
    if (Linkage.empty())
      return true;
    QualType T = VD->getType();
    int64_t Size = T->isIncompleteType() ? 0 : Ctx.getTypeSizeInChars(T).getQuantity();
    Location Loc = locate(VD->getLocation());
    Out.record([&](llvm::json::OStream &J) {
      J.attribute("k", "gv");
      J.attribute("name", Linkage);
      J.attribute("display", VD->getQualifiedNameAsString());
      J.attribute("file", Loc.File);
      J.attribute("line", Loc.Line);
      J.attribute("type", T.getAsString(Policy));
      J.attribute("size", Size);
      J.attribute("static", !VD->isExternallyVisible());
      J.attribute("const", T.isConstQualified());
    });
    return true;
  }

private:
  struct Location {
    std::string File;
    unsigned Line = 0, Col = 0;
  };

  Location locate(SourceLocation Loc) {
    Location L;
    if (Loc.isInvalid())
      return L;
    PresumedLoc P = SM.getPresumedLoc(SM.getExpansionLoc(Loc));
    if (P.isInvalid())
      return L;
    L.File = absolutePath(P.getFilename());
    L.Line = P.getLine();
    L.Col = P.getColumn();
    return L;
  }

  bool inSystemHeader(SourceLocation Loc) {
    return Loc.isValid() && SM.isInSystemHeader(SM.getExpansionLoc(Loc));
  }

  std::string linkageName(const NamedDecl *D) {
    if (!D->getDeclName())
      return std::string();
    if (const auto *FD = dyn_cast<FunctionDecl>(D))
      if (FD->isDependentContext() || FD->getType()->isDependentType())
        return std::string();
    // Block-scope statics and the like have no stable external name before codegen.
    std::string Name = Names.getName(D);
    if (Name.empty())
      Name = D->getQualifiedNameAsString();
    return Name;
  }

  ASTContext &Ctx;
  SourceManager &SM;
  ASTNameGenerator Names;
  Sink &Out;
  PrintingPolicy Policy;
  const FunctionDecl *Current = nullptr;
  std::set<std::tuple<std::string, std::string, unsigned, unsigned>> SeenCalls;
};

class FactConsumer : public ASTConsumer {
public:
  void HandleTranslationUnit(ASTContext &Ctx) override {
    if (!CompileSink.isOpen() || Ctx.getDiagnostics().hasUncompilableErrorOccurred())
      return;
    FactVisitor(Ctx, CompileSink).TraverseDecl(Ctx.getTranslationUnitDecl());
  }
};

class FactAction : public PluginASTAction {
protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 llvm::StringRef InFile) override {
    CompileSinkOpened = true;
    CompileSink.open(CI.getFrontendOpts().OutputFile, InFile, "compile",
                     CI.getTarget().getTriple().str(), CI.getCodeGenOpts().OptimizationLevel);
    return std::make_unique<FactConsumer>();
  }
  bool ParseArgs(const CompilerInstance &, const std::vector<std::string> &) override {
    return true;
  }
  ActionType getActionType() override { return AddBeforeMainAction; }
};

#endif // ABYSS_PASS_ONLY

// ---------------------------------------------------------------------------------------
// IR facts
// ---------------------------------------------------------------------------------------

std::string scopeFile(const llvm::DIScope *Scope) {
  if (!Scope)
    return std::string();
  return absolutePath(Scope->getFilename(), Scope->getDirectory());
}

std::string subprogramName(const llvm::DISubprogram *SP) {
  if (!SP)
    return std::string();
  llvm::StringRef L = SP->getLinkageName();
  return std::string(L.empty() ? SP->getName() : L);
}

class IRFacts : public llvm::PassInfoMixin<IRFacts> {
public:
  explicit IRFacts(const char *Phase) : Phase(Phase) {}

  llvm::PreservedAnalyses run(llvm::Module &M, llvm::ModuleAnalysisManager &MAM) {
    using namespace llvm;
    Sink *Out = sinkFor(M);
    if (!Out)
      return PreservedAnalyses::all();
    auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
    const DataLayout &DL = M.getDataLayout();

    for (Function &F : M) {
      if (F.isDeclaration() || F.hasAvailableExternallyLinkage())
        continue;
      unsigned Insts = 0, Loads = 0, Stores = 0, Calls = 0, IndirectCalls = 0, Allocas = 0;
      uint64_t AllocaBytes = 0;
      std::set<std::string> Callees;
      std::set<std::tuple<std::string, std::string, unsigned>> Inlined;
      std::set<unsigned> IndirectLines;

      for (Instruction &I : instructions(F)) {
        if (isa<DbgInfoIntrinsic>(I))
          continue;
        ++Insts;
        if (isa<LoadInst>(I))
          ++Loads;
        else if (isa<StoreInst>(I))
          ++Stores;
        else if (auto *AI = dyn_cast<AllocaInst>(&I)) {
          ++Allocas;
          if (auto Size = AI->getAllocationSize(DL))
            if (!Size->isScalable())
              AllocaBytes += Size->getFixedValue();
        } else if (auto *CB = dyn_cast<CallBase>(&I)) {
          if (Function *Callee = CB->getCalledFunction()) {
            if (!Callee->isIntrinsic()) {
              ++Calls;
              if (Callees.size() < MaxListEntries)
                Callees.insert(std::string(Callee->getName()));
            }
          } else if (CB->isIndirectCall()) {
            ++Calls;
            ++IndirectCalls;
            if (const DebugLoc &Loc = I.getDebugLoc())
              if (IndirectLines.size() < MaxListEntries)
                IndirectLines.insert(Loc.getLine());
          }
        }
        // Each level of the inlinedAt chain is one call that was inlined into F.
        if (const DILocation *Loc = I.getDebugLoc()) {
          for (const DILocation *At = Loc->getInlinedAt(); At && Inlined.size() < MaxListEntries;
               Loc = At, At = At->getInlinedAt()) {
            const DISubprogram *Callee = Loc->getScope() ? Loc->getScope()->getSubprogram() : nullptr;
            if (Callee)
              Inlined.insert(std::make_tuple(subprogramName(Callee), scopeFile(At->getScope()),
                                             At->getLine()));
          }
        }
      }

      LoopInfo &LI = FAM.getResult<LoopAnalysis>(F);
      unsigned Loops = 0, MaxDepth = 0;
      for (const Loop *L : LI.getLoopsInPreorder()) {
        ++Loops;
        MaxDepth = std::max(MaxDepth, L->getLoopDepth());
      }

      const DISubprogram *SP = F.getSubprogram();
      Out->record([&](json::OStream &J) {
        J.attribute("k", "ir");
        J.attribute("phase", Phase);
        J.attribute("name", F.getName());
        if (SP) {
          J.attribute("file", scopeFile(SP));
          J.attribute("line", SP->getLine());
        }
        J.attribute("insts", Insts);
        J.attribute("blocks", (unsigned)F.size());
        J.attribute("loops", Loops);
        J.attribute("depth", MaxDepth);
        J.attribute("allocas", Allocas);
        J.attribute("alloca_bytes", (int64_t)AllocaBytes);
        J.attribute("loads", Loads);
        J.attribute("stores", Stores);
        J.attribute("calls", Calls);
        J.attribute("icalls", IndirectCalls);
        J.attribute("internal", F.hasLocalLinkage());
        J.attributeArray("attrs", [&] {
          if (F.hasFnAttribute(Attribute::SanitizeAddress))
            J.value("sanitize_address");
          if (F.hasFnAttribute(Attribute::SanitizeThread))
            J.value("sanitize_thread");
          if (F.hasFnAttribute(Attribute::SanitizeMemory))
            J.value("sanitize_memory");
          if (F.hasFnAttribute(Attribute::NoInline))
            J.value("noinline");
          if (F.hasFnAttribute(Attribute::AlwaysInline))
            J.value("alwaysinline");
          if (F.hasFnAttribute(Attribute::OptimizeNone))
            J.value("optnone");
          if (F.hasFnAttribute(Attribute::Cold))
            J.value("cold");
          if (F.hasFnAttribute(Attribute::NoReturn))
            J.value("noreturn");
        });
        J.attributeArray("callees", [&] {
          for (const std::string &C : Callees)
            J.value(C);
        });
        J.attributeArray("icall_lines", [&] {
          for (unsigned L : IndirectLines)
            J.value(L);
        });
        J.attributeArray("inlined", [&] {
          for (const auto &[Callee, File, Line] : Inlined) {
            J.object([&] {
              J.attribute("callee", Callee);
              J.attribute("file", File);
              J.attribute("line", Line);
            });
          }
        });
      });

      for (const Loop *L : LI.getLoopsInPreorder()) {
        DebugLoc Start = L->getStartLoc();
        Out->record([&](json::OStream &J) {
          J.attribute("k", "loop");
          J.attribute("phase", Phase);
          J.attribute("fn", F.getName());
          J.attribute("depth", L->getLoopDepth());
          J.attribute("blocks", L->getNumBlocks());
          if (Start) {
            J.attribute("file", scopeFile(Start->getScope()));
            J.attribute("line", Start.getLine());
            J.attribute("inlined", Start.getInlinedAt() != nullptr);
          }
        });
      }
    }
    return PreservedAnalyses::all();
  }

  static bool isRequired() { return true; }

private:
  Sink *sinkFor(llvm::Module &M) {
    bool Lto = llvm::StringRef(Phase) == "lto";
    if (!Lto) {
      if (!CompileSinkOpened) {
        // No frontend action ran in this process (IR or bitcode input).
        CompileSinkOpened = true;
        CompileSink.open(outputFromCommandLine(selfCommandLine()), M.getSourceFileName(),
                         "compile", M.getTargetTriple().str(), -1);
      }
      return CompileSink.isOpen() ? &CompileSink : nullptr;
    }
    if (!LtoSinkOpened) {
      LtoSinkOpened = true;
      LtoSink.open(outputFromCommandLine(selfCommandLine()), M.getSourceFileName(), "lto",
                   M.getTargetTriple().str(), -1);
    }
    return LtoSink.isOpen() ? &LtoSink : nullptr;
  }

  const char *Phase;
};

} // namespace

#ifndef ABYSS_PASS_ONLY
static clang::FrontendPluginRegistry::Add<FactAction> RegisterAction("abyss",
                                                                     "emit abyss facts");
#endif

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "abyss", "0.1", [](llvm::PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback([](llvm::ModulePassManager &MPM,
                                                  llvm::OptimizationLevel,
                                                  llvm::ThinOrFullLTOPhase Phase) {
              bool PostLink = Phase == llvm::ThinOrFullLTOPhase::FullLTOPostLink ||
                              Phase == llvm::ThinOrFullLTOPhase::ThinLTOPostLink;
              MPM.addPass(IRFacts(PostLink ? "lto" : "compile"));
            });
            PB.registerFullLinkTimeOptimizationLastEPCallback(
                [](llvm::ModulePassManager &MPM, llvm::OptimizationLevel) {
                  MPM.addPass(IRFacts("lto"));
                });
          }};
}
