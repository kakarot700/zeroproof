export class ZeroProofError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "ZeroProofError";
  }
}
