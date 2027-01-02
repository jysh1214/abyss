// The other half of order.cc: a global whose value is computed when the program starts.
volatile int nothing;

__attribute__((noinline)) static int compute()
{
    return 42 + nothing;
}

int late = compute();
