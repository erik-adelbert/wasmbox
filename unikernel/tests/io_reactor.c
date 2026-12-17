/* #38: a reactor module (no _start), built with -mexec-model=reactor: WasmBox
 * refuses it. */
__attribute__((export_name("answer"))) int answer(void) { return 42; }
