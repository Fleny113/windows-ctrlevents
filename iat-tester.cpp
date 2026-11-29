// Experiment: an executable with no imports at all. It makes no API calls and just spins,
// so the import table is empty. Built from scratch with no CRT, not by editing an existing binary.
extern "C" void Entry()
{
    for (volatile unsigned long i = 0;; ++i)
    {
    }
}
