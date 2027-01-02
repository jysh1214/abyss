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
//
// When $ABYSS_AST_OUT names a file, the plugin writes something else, and only that: the
// bodies of the functions, appended to that file, one record ("k": "body") per function:
// the statements and expressions as a tree of small arrays, with the types and
// declarations they refer to. That is what abyss's own checks read; the format is
// described at `BodyWriter`. `abyss build` asks for it in a compiler run of its own,
// apart from the one that makes the object file, so that nothing here can cost a build.

#ifndef ABYSS_PASS_ONLY
#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/DeclTemplate.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/Mangle.h"
#include "clang/AST/RecordLayout.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/OperatorKinds.h"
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
#include <map>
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

// Writes the body of one function as a tree, for the checks on the Rust side. Nothing
// is decided here: the tree says what the source says, with what the compiler knows of
// it (types, sizes, constant values), and leaves out only what is notation.
//
// A node is an array. Its first element names the kind, the next two are the line and
// the column; the column is negative where the code comes out of a macro, and both are
// 0 for code that is not in the function's own file. Nodes nest as the code does, up
// to a depth of 400; what is deeper is an X or an o named "deep", with nothing in it.
// Statements
// have upper-case kinds, expressions lower-case ones, and an expression has its type
// (an index into "types") in fourth place:
//
//   B [stmts]                 block              i value [name]    integer, character, enum constant
//   D decl init               declaration        f                 floating literal
//   I cond then else          if                 s bytes text      string literal (text when short)
//   W cond body               while              n                 null pointer
//   O body cond               do ... while       r decl            variable or function by name
//   F init cond inc body      for                u op e            unary: - ~ ! * & ++x x++ --x x--
//   S cond body               switch             b op e e          binary, assignment, comma
//   C lo hi stmt              case               q cond then else  ? :
//   E stmt                    default            c name args callee noreturn   call
//   K / N / Z                 break, continue, ; t kind explicit e cast, by clang's name
//   R e                       return             x base index      subscript
//   G name / L name stmt      goto, label        m e field arrow last   member
//   X what [children]         anything else      z value type isexpr    sizeof
//                                                l [e]             initializer list
//                                                mc method object args  member call
//                                                oc op args        overloaded operator
//                                                ct args           construction
//                                                nw type size array / dl e array / th
//                                                o what [children] anything else
//
// "decls" are [name, kind, type, flags, value]: kind l(ocal) p(aram) g(lobal) s(tatic
// local) f(unction) o(ther, which a local of the function around a lambda is inside the
// lambda); flags 1 volatile, 2 const; value for a constant of known value. "types" are [i bits signed] [b] [e bits signed name] [f bits] [p to] [l to]
// [a of count] [r name bytes container element count] [v] [n] [x bytes].
//
// A constructor has "ctor" as well: its class, and the members of the class as
// [name, type, given], where given says that the member has a value before the body
// runs (from the constructor's own list, or from an initializer in the class).
//
// Beside the tree a record has the function's names ("name" for the linker's, "display"
// for the source's), its "file", "line" and "col", "tmpl" when it was made from a
// template, "ptr" for the width of a pointer in bits, and "weak" when another
// definition may take its place at link time.
class BodyWriter {
public:
  BodyWriter(ASTContext &Ctx, llvm::json::OStream &J, const FunctionDecl *Function)
      : Ctx(Ctx), SM(Ctx.getSourceManager()), J(J), Policy(Ctx.getPrintingPolicy()),
        Home(SM.getFileID(SM.getExpansionLoc(Function->getLocation()))), Owner(Function) {}

  void stmt(const Stmt *S) {
    if (!S) {
      J.value(nullptr);
      return;
    }
    if (const auto *E = dyn_cast<Expr>(S)) {
      expr(E);
      return;
    }
    if (const auto *A = dyn_cast<AttributedStmt>(S)) {
      stmt(A->getSubStmt());
      return;
    }
    SourceLocation Loc = S->getBeginLoc();
    Nesting Level(*this);
    if (Depth > MaxDepth) {
      node("X", Loc, [&] {
        J.value("deep");
        J.array([] {});
      });
      return;
    }
    if (const auto *C = dyn_cast<CompoundStmt>(S)) {
      node("B", Loc, [&] { J.array([&] { for (const Stmt *Sub : C->body()) stmt(Sub); }); });
    } else if (const auto *DS = dyn_cast<DeclStmt>(S)) {
      std::vector<const VarDecl *> Vars;
      for (const Decl *D : DS->decls())
        if (const auto *VD = dyn_cast<VarDecl>(D))
          Vars.push_back(VD);
      auto One = [&](const VarDecl *VD) {
        node("D", VD->getLocation(), [&] {
          J.value(declId(VD));
          expr(VD->getInit());
        });
      };
      if (Vars.size() == 1)
        One(Vars[0]);
      else
        node("B", Loc, [&] { J.array([&] { for (const VarDecl *VD : Vars) One(VD); }); });
    } else if (const auto *If = dyn_cast<IfStmt>(S)) {
      if (!If->getCond() || If->isConsteval()) {
        other(S);
        return;
      }
      auto Plain = [&] {
        node("I", Loc, [&] {
          expr(If->getCond());
          stmt(If->getThen());
          stmt(If->getElse());
        });
      };
      if (If->getInit() || If->getConditionVariableDeclStmt())
        node("B", Loc, [&] {
          J.array([&] {
            if (If->getInit())
              stmt(If->getInit());
            if (If->getConditionVariableDeclStmt())
              stmt(If->getConditionVariableDeclStmt());
            Plain();
          });
        });
      else
        Plain();
    } else if (const auto *W = dyn_cast<WhileStmt>(S)) {
      if (W->getConditionVariableDeclStmt()) {
        other(S);
        return;
      }
      node("W", Loc, [&] {
        expr(W->getCond());
        stmt(W->getBody());
      });
    } else if (const auto *Do = dyn_cast<DoStmt>(S)) {
      node("O", Loc, [&] {
        stmt(Do->getBody());
        expr(Do->getCond());
      });
    } else if (const auto *For = dyn_cast<ForStmt>(S)) {
      if (For->getConditionVariableDeclStmt()) {
        other(S);
        return;
      }
      node("F", Loc, [&] {
        stmt(For->getInit());
        expr(For->getCond());
        expr(For->getInc());
        stmt(For->getBody());
      });
    } else if (const auto *Sw = dyn_cast<SwitchStmt>(S)) {
      if (Sw->getInit() || Sw->getConditionVariableDeclStmt()) {
        other(S);
        return;
      }
      node("S", Loc, [&] {
        expr(Sw->getCond());
        stmt(Sw->getBody());
      });
    } else if (const auto *Case = dyn_cast<CaseStmt>(S)) {
      node("C", Loc, [&] {
        expr(Case->getLHS());
        expr(Case->getRHS());
        stmt(Case->getSubStmt());
      });
    } else if (const auto *Def = dyn_cast<DefaultStmt>(S)) {
      node("E", Loc, [&] { stmt(Def->getSubStmt()); });
    } else if (isa<BreakStmt>(S)) {
      node("K", Loc, [] {});
    } else if (isa<ContinueStmt>(S)) {
      node("N", Loc, [] {});
    } else if (isa<NullStmt>(S)) {
      node("Z", Loc, [] {});
    } else if (const auto *Ret = dyn_cast<ReturnStmt>(S)) {
      node("R", Loc, [&] { expr(Ret->getRetValue()); });
    } else if (const auto *Goto = dyn_cast<GotoStmt>(S)) {
      node("G", Loc, [&] { J.value(Goto->getLabel()->getName()); });
    } else if (const auto *Label = dyn_cast<LabelStmt>(S)) {
      node("L", Loc, [&] {
        J.value(Label->getName());
        stmt(Label->getSubStmt());
      });
    } else {
      other(S);
    }
  }

  void expr(const Expr *E) {
    if (!E) {
      J.value(nullptr);
      return;
    }
    // Notation, and the wrappers the compiler puts around an expression for its own
    // bookkeeping: the tree has what is inside.
    if (const auto *P = dyn_cast<ParenExpr>(E))
      return expr(P->getSubExpr());
    if (const auto *F = dyn_cast<FullExpr>(E))
      return expr(F->getSubExpr());
    if (const auto *M = dyn_cast<MaterializeTemporaryExpr>(E))
      return expr(M->getSubExpr());
    if (const auto *B = dyn_cast<CXXBindTemporaryExpr>(E))
      return expr(B->getSubExpr());
    if (const auto *Sub = dyn_cast<SubstNonTypeTemplateParmExpr>(E))
      return expr(Sub->getReplacement());
    if (const auto *Def = dyn_cast<CXXDefaultArgExpr>(E))
      return expr(Def->getExpr());
    if (const auto *Def = dyn_cast<CXXDefaultInitExpr>(E))
      return expr(Def->getExpr());
    if (const auto *O = dyn_cast<OpaqueValueExpr>(E))
      if (O->getSourceExpr())
        return expr(O->getSourceExpr());
    if (const auto *G = dyn_cast<GenericSelectionExpr>(E))
      if (!G->isResultDependent())
        return expr(G->getResultExpr());
    if (const auto *Ch = dyn_cast<ChooseExpr>(E))
      if (!Ch->isConditionDependent())
        return expr(Ch->getChosenSubExpr());
    if (const auto *U = dyn_cast<UnaryOperator>(E))
      if (U->getOpcode() == UO_Extension)
        return expr(U->getSubExpr());

    SourceLocation Loc = E->getExprLoc();
    QualType T = E->getType();
    Nesting Level(*this);
    if (Depth > MaxDepth) {
      node("o", Loc, T, [&] {
        J.value("deep");
        J.array([] {});
      });
      return;
    }
    if (const auto *I = dyn_cast<IntegerLiteral>(E)) {
      node("i", Loc, T, [&] { number(llvm::APSInt(I->getValue(), T->isUnsignedIntegerOrEnumerationType())); });
    } else if (const auto *Ch = dyn_cast<CharacterLiteral>(E)) {
      node("i", Loc, T, [&] { J.value((int64_t)Ch->getValue()); });
    } else if (const auto *Bo = dyn_cast<CXXBoolLiteralExpr>(E)) {
      node("i", Loc, T, [&] { J.value((int64_t)Bo->getValue()); });
    } else if (isa<CXXNullPtrLiteralExpr>(E) || isa<GNUNullExpr>(E)) {
      node("n", Loc, T, [] {});
    } else if (isa<FloatingLiteral>(E)) {
      node("f", Loc, T, [] {});
    } else if (const auto *Str = dyn_cast<StringLiteral>(E)) {
      node("s", Loc, T, [&] {
        J.value((int64_t)(Str->getByteLength() + Str->getCharByteWidth()));
        if (Str->getCharByteWidth() == 1 && Str->getByteLength() <= 512)
          J.value(llvm::json::fixUTF8(Str->getBytes()));
        else
          J.value(nullptr);
      });
    } else if (const auto *Pre = dyn_cast<PredefinedExpr>(E)) {
      if (Pre->getFunctionName())
        expr(Pre->getFunctionName());
      else
        other(E);
    } else if (const auto *Ref = dyn_cast<DeclRefExpr>(E)) {
      if (const auto *EC = dyn_cast<EnumConstantDecl>(Ref->getDecl()))
        node("i", Loc, T, [&] {
          number(EC->getInitVal());
          J.value(EC->getName());
        });
      else
        node("r", Loc, T, [&] { J.value(declId(Ref->getDecl())); });
    } else if (const auto *U = dyn_cast<UnaryOperator>(E)) {
      node("u", Loc, T, [&] {
        llvm::StringRef Op = UnaryOperator::getOpcodeStr(U->getOpcode());
        if (U->isIncrementDecrementOp())
          J.value(U->isPostfix() ? ("x" + Op).str() : (Op + "x").str());
        else
          J.value(Op);
        expr(U->getSubExpr());
      });
    } else if (const auto *B = dyn_cast<BinaryOperator>(E)) {
      node("b", Loc, T, [&] {
        J.value(B->getOpcodeStr());
        expr(B->getLHS());
        expr(B->getRHS());
      });
    } else if (const auto *Q = dyn_cast<AbstractConditionalOperator>(E)) {
      node("q", Loc, T, [&] {
        expr(Q->getCond());
        expr(Q->getTrueExpr());
        expr(Q->getFalseExpr());
      });
    } else if (const auto *Op = dyn_cast<CXXOperatorCallExpr>(E)) {
      node("oc", Loc, T, [&] {
        J.value(getOperatorSpelling(Op->getOperator()));
        J.array([&] { for (const Expr *A : Op->arguments()) expr(A); });
      });
    } else if (const auto *MC = dyn_cast<CXXMemberCallExpr>(E)) {
      node("mc", Loc, T, [&] {
        const CXXMethodDecl *MD = MC->getMethodDecl();
        if (MD && MD->getIdentifier())
          J.value(MD->getName());
        else
          J.value(MD ? MD->getNameAsString() : std::string());
        expr(MC->getImplicitObjectArgument());
        J.array([&] { for (const Expr *A : MC->arguments()) expr(A); });
      });
    } else if (const auto *Call = dyn_cast<CallExpr>(E)) {
      node("c", Loc, T, [&] {
        const FunctionDecl *Callee = Call->getDirectCallee();
        if (Callee)
          J.value(Callee->getQualifiedNameAsString());
        else
          J.value(nullptr);
        J.array([&] { for (const Expr *A : Call->arguments()) expr(A); });
        if (Callee)
          J.value(nullptr);
        else
          expr(Call->getCallee());
        bool NoReturn = Callee && Callee->isNoReturn();
        if (!NoReturn)
          if (const auto *FT = Call->getCallee()->getType()->getPointeeType().isNull()
                                   ? nullptr
                                   : Call->getCallee()->getType()->getPointeeType()->getAs<FunctionType>())
            NoReturn = FT->getNoReturnAttr();
        J.value(NoReturn ? 1 : 0);
      });
    } else if (const auto *Cast = dyn_cast<CastExpr>(E)) {
      node("t", Loc, T, [&] {
        J.value(Cast->getCastKindName());
        J.value(isa<ExplicitCastExpr>(Cast) ? 1 : 0);
        expr(Cast->getSubExpr());
      });
    } else if (const auto *Sub = dyn_cast<ArraySubscriptExpr>(E)) {
      node("x", Loc, T, [&] {
        expr(Sub->getBase());
        expr(Sub->getIdx());
      });
    } else if (const auto *Mem = dyn_cast<MemberExpr>(E)) {
      node("m", Loc, T, [&] {
        expr(Mem->getBase());
        J.value(Mem->getMemberDecl()->getNameAsString());
        J.value(Mem->isArrow() ? 1 : 0);
        bool Last = false;
        if (const auto *FD = dyn_cast<FieldDecl>(Mem->getMemberDecl())) {
          unsigned Count = 0;
          for (const FieldDecl *Each : FD->getParent()->fields()) {
            (void)Each;
            ++Count;
          }
          Last = FD->getFieldIndex() + 1 == Count;
        }
        J.value(Last ? 1 : 0);
      });
    } else if (const auto *Size = dyn_cast<UnaryExprOrTypeTraitExpr>(E)) {
      Expr::EvalResult Result;
      if (Size->getKind() == UETT_SizeOf && !Size->isValueDependent() && Size->EvaluateAsInt(Result, Ctx)) {
        node("z", Loc, T, [&] {
          number(Result.Val.getInt());
          J.value(typeId(Size->getTypeOfArgument()));
          J.value(Size->isArgumentType() ? 0 : 1);
        });
      } else if (!Size->isValueDependent() && Size->EvaluateAsInt(Result, Ctx)) {
        node("i", Loc, T, [&] { number(Result.Val.getInt()); });
      } else {
        node("o", Loc, T, [&] {
          J.value("sizeof");
          J.array([] {});
        });
      }
    } else if (const auto *List = dyn_cast<InitListExpr>(E)) {
      const InitListExpr *Sem = List->isSemanticForm() ? List : List->getSemanticForm();
      if (!Sem)
        Sem = List;
      node("l", Loc, T, [&] { J.array([&] { for (const Expr *Init : Sem->inits()) expr(Init); }); });
    } else if (isa<CXXThisExpr>(E)) {
      node("th", Loc, T, [] {});
    } else if (const auto *New = dyn_cast<CXXNewExpr>(E)) {
      node("nw", Loc, T, [&] {
        J.value(typeId(New->getAllocatedType()));
        if (auto Count = New->getArraySize())
          expr(*Count);
        else
          J.value(nullptr);
        J.value(New->isArray() ? 1 : 0);
      });
    } else if (const auto *Del = dyn_cast<CXXDeleteExpr>(E)) {
      node("dl", Loc, T, [&] {
        expr(Del->getArgument());
        J.value(Del->isArrayForm() ? 1 : 0);
      });
    } else if (const auto *Ctor = dyn_cast<CXXConstructExpr>(E)) {
      node("ct", Loc, T, [&] { J.array([&] { for (const Expr *A : Ctor->arguments()) expr(A); }); });
    } else if (isa<LambdaExpr>(E)) {
      // Its body is a function of its own and is not looked into from here.
      node("o", Loc, T, [&] {
        J.value("lambda");
        J.array([] {});
      });
    } else {
      // What only asks the compiler a question: its operand is not code that runs.
      bool Asks = isa<OffsetOfExpr>(E) || isa<CXXNoexceptExpr>(E) || isa<ExpressionTraitExpr>(E) ||
                  isa<TypeTraitExpr>(E) || isa<ArrayTypeTraitExpr>(E) || isa<SizeOfPackExpr>(E) ||
                  isa<RequiresExpr>(E) || isa<ConceptSpecializationExpr>(E);
      if (const auto *Id = dyn_cast<CXXTypeidExpr>(E))
        Asks = Id->isTypeOperand() || !Id->isPotentiallyEvaluated();
      Expr::EvalResult Result;
      if (Asks && !E->isValueDependent() && T->isIntegralOrEnumerationType() && E->EvaluateAsInt(Result, Ctx))
        node("i", Loc, T, [&] { number(Result.Val.getInt()); });
      else if (Asks)
        node("o", Loc, T, [&] {
          J.value(E->getStmtClassName());
          J.array([] {});
        });
      else
        other(E);
    }
  }

  void ctor(const CXXConstructorDecl *C) {
    const CXXRecordDecl *RD = C->getParent();
    std::set<const FieldDecl *> Given;
    for (const CXXCtorInitializer *Init : C->inits()) {
      if (const FieldDecl *F = Init->getMember())
        Given.insert(F->getCanonicalDecl());
      else if (const IndirectFieldDecl *Indirect = Init->getIndirectMember())
        for (const NamedDecl *Each : Indirect->chain())
          if (const auto *F = dyn_cast<FieldDecl>(Each))
            Given.insert(F->getCanonicalDecl());
    }
    J.attributeObject("ctor", [&] {
      J.attribute("class", RD->getNameAsString());
      J.attribute("union", RD->isUnion());
      J.attribute("delegates", C->isDelegatingConstructor());
      J.attributeArray("fields", [&] {
        for (const FieldDecl *F : RD->fields()) {
          if (!F->getDeclName())
            continue;
          J.array([&] {
            J.value(F->getNameAsString());
            J.value(typeId(F->getType()));
            J.value(Given.count(F->getCanonicalDecl()) ? 1 : 0);
          });
        }
      });
    });
  }

  // The declarations and types the tree referred to, after the tree.
  void tables() {
    J.attributeArray("decls", [&] {
      for (const DeclInfo &D : Decls) {
        J.array([&] {
          J.value(D.Name);
          J.value(std::string(1, D.Kind));
          J.value(D.Type);
          J.value(D.Flags);
          if (D.HasValue)
            number(D.Value);
          else
            J.value(nullptr);
        });
      }
    });
    J.attributeArray("types", [&] {
      for (const TypeInfo &T : Types) {
        J.array([&] {
          J.value(std::string(1, T.Kind));
          switch (T.Kind) {
          case 'i':
            J.value(T.A);
            J.value(T.B);
            break;
          case 'e':
            J.value(T.A);
            J.value(T.B);
            J.value(T.Name);
            break;
          case 'f':
          case 'p':
          case 'l':
          case 'x':
            J.value(T.A);
            break;
          case 'a':
            J.value(T.A);
            J.value(T.B);
            break;
          case 'r':
            J.value(T.Name);
            J.value(T.A);
            J.value(T.Extra);
            J.value(T.B);
            J.value(T.C);
            break;
          default:
            break;
          }
        });
      }
    });
  }

private:
  // Code nested deeper than this is left out, as something unknown: a reader that
  // follows the tree by recursion, as this writer does, has to know where it ends.
  static constexpr unsigned MaxDepth = 400;
  unsigned Depth = 0;
  struct Nesting {
    explicit Nesting(BodyWriter &W) : W(W) { ++W.Depth; }
    ~Nesting() { --W.Depth; }
    BodyWriter &W;
  };

  struct TypeInfo {
    char Kind = 'x';
    int64_t A = -1, B = -1, C = -1;
    std::string Name, Extra;
  };
  struct DeclInfo {
    std::string Name;
    char Kind = 'o';
    int64_t Type = 0;
    int64_t Flags = 0;
    bool HasValue = false;
    llvm::APSInt Value;
  };

  void number(const llvm::APSInt &V) {
    if (V.isSigned() ? V.isSignedIntN(64) : V.isIntN(63))
      J.value(V.isSigned() ? V.getSExtValue() : (int64_t)V.getZExtValue());
    else
      J.value(llvm::toString(V, 10));
  }

  template <typename Fn> void node(const char *Kind, SourceLocation Loc, Fn &&Rest) {
    J.array([&] {
      J.value(Kind);
      position(Loc);
      Rest();
    });
  }

  template <typename Fn> void node(const char *Kind, SourceLocation Loc, QualType T, Fn &&Rest) {
    J.array([&] {
      J.value(Kind);
      position(Loc);
      J.value(typeId(T));
      Rest();
    });
  }

  // A line and a column are of the file the function is in. Code that comes into the
  // body from another file (a default argument, an included fragment) has no position.
  void position(SourceLocation Loc) {
    int64_t Line = 0, Col = 0;
    if (Loc.isValid() && SM.getFileID(SM.getExpansionLoc(Loc)) == Home) {
      PresumedLoc P = SM.getPresumedLoc(SM.getExpansionLoc(Loc));
      if (P.isValid()) {
        Line = P.getLine();
        Col = P.getColumn();
        if (Loc.isMacroID())
          Col = -Col;
      }
    }
    J.value(Line);
    J.value(Col);
  }

  // A statement or expression the tree has no kind for: its name and what is in it.
  void other(const Stmt *S) {
    const auto *E = dyn_cast<Expr>(S);
    auto Rest = [&] {
      J.value(S->getStmtClassName());
      J.array([&] {
        for (const Stmt *Child : S->children())
          if (Child)
            stmt(Child);
      });
    };
    if (E)
      node("o", E->getExprLoc(), E->getType(), Rest);
    else
      node("X", S->getBeginLoc(), Rest);
  }

  int64_t declId(const ValueDecl *D) {
    D = cast<ValueDecl>(D->getCanonicalDecl());
    auto Found = DeclIds.find(D);
    if (Found != DeclIds.end())
      return Found->second;
    DeclInfo Info;
    Info.Name = D->getNameAsString();
    QualType T = D->getType();
    Info.Type = typeId(T);
    QualType Inner = T.getNonReferenceType();
    if (Inner.isVolatileQualified())
      Info.Flags |= 1;
    if (Inner.isConstQualified())
      Info.Flags |= 2;
    const auto *Var = dyn_cast<VarDecl>(D);
    if (Var && !Var->hasGlobalStorage() && Var->getDeclContext() != Owner) {
      // A variable of the function around a lambda, seen from inside the lambda: what
      // it holds is decided out there.
      Info.Kind = 'o';
    } else if (isa<ParmVarDecl>(D)) {
      Info.Kind = 'p';
    } else if (Var) {
      Info.Kind = Var->isStaticLocal() ? 's' : (Var->hasGlobalStorage() ? 'g' : 'l');
    } else if (isa<FunctionDecl>(D)) {
      Info.Kind = 'f';
    }
    // A constant whose value the compiler knows: `const int n = 10;`.
    const VarDecl *Def = nullptr;
    if (Var && !isa<ParmVarDecl>(D) && Inner.isConstQualified() && Inner->isIntegralOrEnumerationType() &&
        !Inner.isVolatileQualified())
      if (const Expr *Init = Var->getAnyInitializer(Def)) {
        Expr::EvalResult Result;
        if (!Init->isValueDependent() && Init->EvaluateAsInt(Result, Ctx)) {
          Info.HasValue = true;
          Info.Value = Result.Val.getInt();
        }
      }
    int64_t Id = Decls.size();
    Decls.push_back(Info);
    DeclIds[D] = Id;
    return Id;
  }

  int64_t typeId(QualType T) {
    if (T.isNull())
      return addType(TypeInfo());
    T = T.getCanonicalType().getUnqualifiedType();
    auto Found = TypeIds.find(T.getAsOpaquePtr());
    if (Found != TypeIds.end())
      return Found->second;
    // The place is taken first: a type can lead back to itself through a pointer.
    int64_t Id = addType(TypeInfo());
    TypeIds[T.getAsOpaquePtr()] = Id;
    TypeInfo Info;
    // Not everything the compiler calls a type is the type of an object: the type of
    // `obj.method` before it is called, of an overloaded name, of `auto` not yet known.
    bool Sized = !T->isIncompleteType() && !T->isDependentType() && !T->isFunctionType() &&
                 !T->isPlaceholderType() && !T->isUndeducedType() && !T->isSizelessType() &&
                 !T->containsErrors();
    if (T->isVoidType()) {
      Info.Kind = 'v';
    } else if (T->isBooleanType()) {
      Info.Kind = 'b';
    } else if (T->isEnumeralType() && Sized) {
      Info.Kind = 'e';
      Info.A = Ctx.getTypeSize(T);
      Info.B = T->isSignedIntegerOrEnumerationType();
      Info.Name = T.getAsString(Policy);
    } else if (T->isIntegerType() && Sized) {
      Info.Kind = 'i';
      Info.A = Ctx.getTypeSize(T);
      Info.B = T->isSignedIntegerType();
    } else if (T->isRealFloatingType()) {
      Info.Kind = 'f';
      Info.A = Ctx.getTypeSize(T);
    } else if (T->isPointerType()) {
      Info.Kind = 'p';
      Info.A = typeId(T->getPointeeType());
    } else if (T->isReferenceType()) {
      Info.Kind = 'l';
      Info.A = typeId(T->getPointeeType());
    } else if (const ArrayType *AT = Ctx.getAsArrayType(T)) {
      Info.Kind = 'a';
      Info.A = typeId(AT->getElementType());
      if (const auto *CAT = dyn_cast<ConstantArrayType>(AT))
        Info.B = (int64_t)CAT->getSize().getLimitedValue(INT64_MAX);
    } else if (T->isFunctionType()) {
      Info.Kind = 'n';
    } else if (const RecordDecl *RD = T->getAsRecordDecl()) {
      Info.Kind = 'r';
      Info.Name = T.getAsString(Policy);
      if (Sized && !RD->isInvalidDecl())
        Info.A = Ctx.getTypeSizeInChars(T).getQuantity();
      // The containers of the C++ library, by what they are and what they hold.
      if (const auto *Spec = dyn_cast<ClassTemplateSpecializationDecl>(RD)) {
        if (Spec->isInStdNamespace() && Spec->getIdentifier()) {
          Info.Extra = std::string(Spec->getName());
          const TemplateArgumentList &Args = Spec->getTemplateArgs();
          if (Args.size() > 0 && Args[0].getKind() == TemplateArgument::Type)
            Info.B = typeId(Args[0].getAsType());
          if (Args.size() > 1 && Args[1].getKind() == TemplateArgument::Integral)
            Info.C = Args[1].getAsIntegral().getLimitedValue(INT64_MAX);
        }
      }
    } else {
      Info.Kind = 'x';
      if (Sized)
        Info.A = Ctx.getTypeSizeInChars(T).getQuantity();
    }
    Types[Id] = Info;
    return Id;
  }

  int64_t addType(const TypeInfo &Info) {
    Types.push_back(Info);
    return Types.size() - 1;
  }

  ASTContext &Ctx;
  SourceManager &SM;
  llvm::json::OStream &J;
  PrintingPolicy Policy;
  FileID Home;
  const DeclContext *Owner;
  std::vector<TypeInfo> Types;
  std::vector<DeclInfo> Decls;
  std::map<const void *, int64_t> TypeIds;
  std::map<const ValueDecl *, int64_t> DeclIds;
};

// The file the bodies go to; see the top of this file.
FILE *BodyFile = nullptr;

const char *bodiesPath() {
  const char *Path = std::getenv("ABYSS_AST_OUT");
  return Path && *Path ? Path : nullptr;
}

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
    writeBody(D, Linkage);
    return true;
  }

  // The body of a lambda is a function of its own, which is not declared anywhere a
  // traversal of declarations comes by.
  bool VisitLambdaExpr(LambdaExpr *E) {
    if (!BodyFile)
      return true;
    const CXXMethodDecl *Call = E->getCallOperator();
    if (!Call || !Call->doesThisDeclarationHaveABody() || Call->isDependentContext() ||
        Call->getDescribedFunctionTemplate() || inSystemHeader(Call->getLocation()))
      return true;
    std::string Linkage = linkageName(Call);
    if (!Linkage.empty())
      writeBody(Call, Linkage);
    return true;
  }

  void writeBody(const FunctionDecl *D, const std::string &Linkage) {
    if (!BodyFile || D->isDefaulted() || D->isInvalidDecl())
      return;
    Location Begin = locate(D->getLocation());
    std::string Line;
    {
      llvm::raw_string_ostream OS(Line);
      llvm::json::OStream J(OS);
      J.object([&] {
        J.attribute("k", "body");
        J.attribute("name", Linkage);
        J.attribute("display", D->getQualifiedNameAsString());
        J.attribute("file", Begin.File);
        J.attribute("line", Begin.Line);
        J.attribute("col", Begin.Col);
        J.attribute("tmpl", D->isTemplateInstantiation());
        J.attribute("ptr", (int64_t)Ctx.getTargetInfo().getPointerWidth(LangAS::Default));
        if (D->isWeak())
          J.attribute("weak", true);
        BodyWriter Body(Ctx, J, D);
        J.attributeBegin("tree");
        Body.stmt(D->getBody());
        J.attributeEnd();
        if (const auto *Ctor = dyn_cast<CXXConstructorDecl>(D))
          Body.ctor(Ctor);
        Body.tables();
      });
    }
    Line.push_back('\n');
    std::fwrite(Line.data(), 1, Line.size(), BodyFile);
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
    if (Ctx.getDiagnostics().hasUncompilableErrorOccurred())
      return;
    if (const char *Bodies = bodiesPath()) {
      // One command can compile several sources, one after the other: each adds its own.
      BodyFile = std::fopen(Bodies, "a");
      if (!BodyFile)
        return;
      FactVisitor(Ctx, CompileSink).TraverseDecl(Ctx.getTranslationUnitDecl());
      std::fclose(BodyFile);
      BodyFile = nullptr;
      return;
    }
    if (CompileSink.isOpen())
      FactVisitor(Ctx, CompileSink).TraverseDecl(Ctx.getTranslationUnitDecl());
  }
};

class FactAction : public PluginASTAction {
protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 llvm::StringRef InFile) override {
    CompileSinkOpened = true;
    // A run that is asked for the bodies writes no fragment: the sink stays closed.
    if (!bodiesPath())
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
