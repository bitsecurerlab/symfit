/*
 * Program-side shim, compiled with the same freestanding flags as the
 * Test-Comp program object (SSE allowed when the task uses floating point).
 */
extern unsigned int __tc_nondet_f32_bits(void);
extern unsigned long long __tc_nondet_f64_bits(void);

#ifdef TC_USE_FPU
float __VERIFIER_nondet_float(void)
{
	unsigned int bits = __tc_nondet_f32_bits();
	float r;
	__builtin_memcpy(&r, &bits, sizeof(r));
	return r;
}

double __VERIFIER_nondet_double(void)
{
	unsigned long long bits = __tc_nondet_f64_bits();
	double r;
	__builtin_memcpy(&r, &bits, sizeof(r));
	return r;
}
#endif
