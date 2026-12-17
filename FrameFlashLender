// SPDX-License-Identifier: MIT
pragma solidity >=0.9.0;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Proof of concept: a flash loan that spans several EIP-8141 frames (Hegota Devnet 0). 
/// Needs the experimental solc of argotorg/solidity#17416 (`--experimental --evm-version bogota`).
///
/// The loan is safe because of the atomic batch (flag 0x4): when a frame of the batch fails, all its frames are rolled
/// back, the loan transfer included. The first frame from the current one without the flag ends the batch; borrow()
/// requires that frame to be a DEFAULT frame (caller 0xaa, can't be faked) to this contract, without value, calling
/// settle(). settle() reverts unless the lender holds its old balance + fee. Debts are kept in normal storage:
/// transient storage is discarded between frames.
contract FrameFlashLender {    
    address constant ENTRY_POINT = address(0xaa);
    uint256 constant MODE_DEFAULT = 0;
    uint256 public constant FEE_DIVISOR = 1000;                       // 0.1%, rounded up
    IERC20 public immutable TOKEN;
    address public immutable owner;

    /// keccak256(signature hash, settle frame) => balance settle() must find
    mapping(bytes32 => uint256) public expected;

    event Borrowed(address indexed borrower, uint256 amount, uint256 fee, uint256 settleFrame, uint256 balanceBefore);
    event Settled(uint256 balance);
    event Withdrawn(address indexed to, uint256 amount);
    error BadLayout();
    error AlreadyBorrowed();
    error NotSettleFrame();
    error NotRepaid(uint256 balance, uint256 expected);
    error NotOwner();

    constructor(address token_, address owner_) {
        TOKEN = IERC20(token_);
        owner = owner_;   
    }

    function borrow(uint256 amount) external {
        uint256 cur = tx.frameindex;
        uint256 n = tx.framecount;
        uint256 s = cur;
        while (s < n && tx.frameatomic(s)) s++;                       // first frame without the flag ends the batch
        require(amount > 0 && s > cur && s < n, BadLayout());         // current frame is in a batch that ends
        require(tx.frametarget(s) == address(this), BadLayout());
        require(tx.framemode(s) == MODE_DEFAULT, BadLayout());
        require(tx.framevalue(s) == 0, BadLayout());
        require(bytes4(tx.framedataword(s, 0)) == this.settle.selector, BadLayout());

        bytes32 key = keccak256(abi.encode(tx.sighash, s));
        require(expected[key] == 0, AlreadyBorrowed());
        uint256 fee = (amount + FEE_DIVISOR - 1) / FEE_DIVISOR;
        uint256 balanceBefore = TOKEN.balanceOf(address(this));
        expected[key] = balanceBefore + fee;                          // old balance + fee
        require(TOKEN.transfer(msg.sender, amount));
        emit Borrowed(msg.sender, amount, fee, s, balanceBefore);
    }

    function settle() external {
        require(msg.sender == ENTRY_POINT, NotSettleFrame());          // only as a DEFAULT frame
        bytes32 key = keccak256(abi.encode(tx.sighash, tx.frameindex));
        uint256 want = expected[key];
        require(want != 0, NotSettleFrame());
        uint256 bal = TOKEN.balanceOf(address(this));
        require(bal >= want, NotRepaid(bal, want));                    // reverting unrolls the whole batch
        delete expected[key];
        emit Settled(bal);
    }

    /// Takes out liquidity and fees. Inside a loan's batch this lowers the balance, so settle() fails and the
    /// batch is unrolled, the withdrawal included.
    function withdraw(address to, uint256 amount) external {
        require(msg.sender == owner, NotOwner());
        require(TOKEN.transfer(to, amount));
        emit Withdrawn(to, amount);
    }
}
